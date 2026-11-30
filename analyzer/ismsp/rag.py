"""explanationKo 생성 (RAG 담당) — 규칙 기반 구현.

역할:
  - 입력: LLM 생성이 필요한 항목 리스트(NONE·MISSING은 서버가 템플릿 처리하므로 제외됨).
  - 출력: [{"controlId": ..., "explanationKo": ...}, ...] (이 두 필드만).
  - explanationSource(LLM)는 서버(explanations.py)가 채운다.

설계:
  - 팀 확정안(RAG_explanationKo_문구확정안)의 D-1~D-6 조합별 문구를 규칙으로 구현.
  - 판정 필드(status/coverageLevel/relatedRiskDetected/findings/judgmentReasonKo 등)는
    읽기만 하고 절대 수정하지 않는다(프로젝트 불변식②). 반환도 explanationKo만 한다.
  - 같은 입력 → 같은 출력(결정론). 네트워크·랜덤·시각 미사용.

조합 → 문구 매핑:
  D-1  FULL      + SATISFIED               → 위반 없음 확인
  D-2  FULL      + NEEDS_REVIEW            → 위반 확정, 조치 필요
  D-3  PARTIAL   + NEEDS_REVIEW            → 위반 + 미분석 영역(담당자 검토)
  D-4  PARTIAL   + INSUFFICIENT_EVIDENCE   → 위반 없음이나 미충족(오해 방지)
  D-5  REFERENCE_ONLY + risk=True          → 참고 신호 있음, 판정은 담당자
  D-6  REFERENCE_ONLY + risk=False         → 참고 신호 없음, 판정은 담당자
"""
from __future__ import annotations

from typing import Any

from .rag_preprocess import preprocess_control

from .rag_validator import validate_explanation

def _finding_count(control: dict[str, Any]) -> int:
    """위반/위험 신호 건수.

    riskCount(mapper가 계산한 단일 소스, D27-USAGE 포함)가 있으면 그것을
    우선 사용한다. mapper와 다른 값을 만들지 않기 위해 여기서 재계산하지 않는다.
    D27-USAGE를 쓰지 않는 통제는 riskCount가 None이므로 기존과 동일하게
    findings 길이를 그대로 쓴다(회귀 없음).
    """
    risk_count = control.get("riskCount")
    if risk_count is not None:
        return risk_count
    return len(control.get("findings") or [])


def _primary_title(control: dict[str, Any]) -> str:
    """가장 먼저 나오는 finding의 제목(설명 본문에 인용)."""
    findings = control.get("findings") or []
    if not findings:
        return ""
    return findings[0].get("titleKo") or ""


def _primary_severity(control: dict[str, Any]) -> str:
    findings = control.get("findings") or []
    if not findings:
        return ""
    return findings[0].get("severity") or ""


def _checked_ko(control: dict[str, Any]) -> str:
    scope = control.get("autoScope") or {}
    return scope.get("checkedKo") or "자동 점검 범위"


def _explain_one(control: dict[str, Any]) -> str:
    """단일 항목 → explanationKo. 확정안 D-1~D-6 분기."""
    cov = control.get("coverageLevel")
    status = control.get("status")
    risk = control.get("relatedRiskDetected")
    n = _finding_count(control)
    checked = _checked_ko(control)

    # D-1: FULL + SATISFIED — 위반 없음 확인 (과장하지 않되 확인 사실 서술)
    if cov == "FULL" and status == "SATISFIED":
        return (
            f"자동 점검 결과 관련 위반이 발견되지 않았습니다. "
            f"{checked}에서 검사를 수행했으며 위반 사항은 없습니다."
        )

    # D-2: FULL + NEEDS_REVIEW — 위반 확정, 조치 필요
    if cov == "FULL" and status == "NEEDS_REVIEW":
        title = _primary_title(control)
        sev = _primary_severity(control)
        detail = f" {title}({sev})가 확인되었습니다." if title else ""
        return (
            f"자동 점검 결과 위반 {n}건이 확인되어 조치가 필요합니다.{detail} "
            f"세부 내용은 발견 항목과 권고 조치를 확인하시기 바랍니다."
        )

    # D-3: PARTIAL + NEEDS_REVIEW — 위반 + 미분석 영역(담당자 검토 필수)
    if cov == "PARTIAL" and status == "NEEDS_REVIEW":
        return (
            f"자동 점검 범위에서 위반 {n}건이 확인되어 조치가 필요합니다. "
            f"다만 자동 점검은 {checked}에 한정되며, 나머지 영역은 담당자 검토가 필요합니다."
        )

    # D-4: PARTIAL + INSUFFICIENT_EVIDENCE — 위반 없음이나 미충족(오해 방지 최우선)
    if cov == "PARTIAL" and status == "INSUFFICIENT_EVIDENCE":
        return (
            f"자동 점검 범위에서는 위반이 발견되지 않았으나, 항목 전체를 충족으로 "
            f"판정하지 않았습니다. 자동 확인은 {checked}에 한정되며, 나머지 영역은 "
            f"담당자 검토가 필요합니다."
        )

    # D-5 / D-6: REFERENCE_ONLY — 참고 신호일 뿐 판정 근거 아님
    if cov == "REFERENCE_ONLY":
        if risk is True:
            title = _primary_title(control)
            detail = f" {title} 등은 참고 신호이며 이 항목의 판정 근거는 아닙니다." if title else ""
            return (
                f"이 항목은 자동 판정 대상이 아니며, 관련 참고 위험 신호 {n}건이 "
                f"확인되었습니다.{detail} 담당자 검토가 필요합니다."
            )
        else:
            return (
                "이 항목은 자동 판정 대상이 아니며, 관련 참고 위험 신호도 확인되지 "
                "않았습니다. 항목 판정은 담당자 검토가 필요합니다."
            )

    # 예상 밖 조합 — 빈 문자열 반환 시 서버가 FALLBACK 처리(판정 근거 보존)
    return ""


def generate_explanations(controls: list[dict]) -> list[dict]:
    """LLM 대상 항목 리스트 → [{controlId, explanationKo}, ...].

    설명 생성 전에 findings를 정리하고,
    생성 후에는 판정 결과와 모순되지 않는지 검증한다.

    검증에 실패한 항목은 반환하지 않는다.
    그러면 서버(explanations.py)가 해당 항목을 FALLBACK 처리한다.
    """

    results: list[dict] = []

    for c in controls:
        control_id = c.get("controlId")
        if not control_id:
            continue

        # 1. 설명 생성에 사용할 findings 정리
        prepared_control = preprocess_control(c)

        # 2. explanationKo 생성
        text = _explain_one(prepared_control)

        # 3. 빈 문자열이면 반환하지 않음
        if not text:
            continue

        # 4. 생성된 설명 검증
        violations = validate_explanation(
            prepared_control,
            text,
        )

        # 5. 검증 실패 시 반환하지 않음
        # 서버가 controlId 누락을 감지해 FALLBACK 처리한다.
        if violations:
            continue

        # 6. 검증에 통과한 설명만 반환
        results.append(
            {
                "controlId": control_id,
                "explanationKo": text,
            }
        )

    return results
