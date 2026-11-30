"""explanationKo 후처리 — RAG/템플릿 결과를 ISMS-P 보고서에 병합.

설계 원칙(프로젝트 불변식②: 판정면 ↔ 근거면 분리):
  - 이 모듈은 **explanationKo·explanationSource 두 필드만** 쓴다.
  - 판정 필드(status/coverageLevel/relatedRiskDetected/inputAssessment/
    findings/judgmentReasonKo/autoScope)는 읽기만 하고 절대 쓰지 않는다.
  - RAG 함수는 전체 보고서가 아니라 3필드 결과 리스트만 반환하므로,
    판정 필드를 덮을 경로가 구조적으로 존재하지 않는다.

처리 규칙(RAG_explanationKo_문구확정안 기준):
  - coverageLevel == NONE          → 템플릿(자동 판정 대상 아님), source=TEMPLATE
  - inputAssessment.state==MISSING → 템플릿(입력 누락), source=TEMPLATE
  - 그 외                          → RAG 생성, source=LLM
  - RAG 실패/누락                  → 폴백(judgmentReasonKo 보존), source=FALLBACK
"""
from __future__ import annotations

from typing import Any, Callable, Iterable, Literal

ExplanationSource = Literal["LLM", "TEMPLATE", "FALLBACK"]

#: RAG가 절대 변경할 수 없는 판정 필드(검증용).
JUDGMENT_FIELDS: frozenset[str] = frozenset(
    {
        "controlId",
        "controlNameKo",
        "coverageLevel",
        "status",
        "relatedRiskDetected",
        "inputAssessment",
        "autoScope",
        "findings",
        "riskCount",
        "judgmentReasonKo",
        "remediationKo",
        "manualCheckpoints",
        "requiredEvidence",
        "relatedRegulations",
    }
)

#: 후처리가 쓸 수 있는 유일한 필드.
WRITABLE_FIELDS: frozenset[str] = frozenset({"explanationKo", "explanationSource"})

# ─────────────────────────────────────────────────────────
# 템플릿 / 폴백 문구  (RAG_explanationKo_문구확정안 기준)
# ─────────────────────────────────────────────────────────
#: B-1. NONE(자동 판정 대상 아님)
_TEMPLATE_NONE = "자동 판정 대상이 아니므로 담당자 확인이 필요합니다."

#: B-2. 입력 누락(MISSING) — "입력만 있으면 판정 가능"을 명시해 NONE과 구분
_TEMPLATE_MISSING = (
    "판정에 필요한 입력({missing_inputs})이 제공되지 않아 자동 판정을 수행하지 "
    "못했습니다. 해당 입력이 제공되면 자동 판정이 가능합니다."
)

#: C. LLM 생성 실패 시 — 판정 근거를 보존해 정보 손실을 줄인다
_FALLBACK_TEXT = "설명 생성에 실패하여 판정 결과 요약만 제공합니다. 판정 근거: {reason}"


def render_none_template(control: dict[str, Any]) -> str:
    """B-1. NONE 항목 고정 문구(항목명 미포함 — 조사 문제 회피)."""
    return _TEMPLATE_NONE


def render_missing_template(control: dict[str, Any]) -> str:
    """B-2. 입력 누락 항목 문구. missingInputs만 치환."""
    missing = control.get("inputAssessment", {}).get("missingInputs") or []
    return _TEMPLATE_MISSING.format(missing_inputs=", ".join(missing))


def render_fallback(control: dict[str, Any]) -> str:
    """C. LLM 생성 실패 시 기본 문구(judgmentReasonKo 보존)."""
    return _FALLBACK_TEXT.format(reason=control.get("judgmentReasonKo") or "")


# ─────────────────────────────────────────────────────────
# 분기 / 병합
# ─────────────────────────────────────────────────────────
def is_missing_input(control: dict[str, Any]) -> bool:
    """판정 입력이 누락된 항목인지(inputAssessment.state == MISSING)."""
    return control.get("inputAssessment", {}).get("state") == "MISSING"


def needs_llm(control: dict[str, Any]) -> bool:
    """LLM 생성 대상인지.

    확정안 기준: NONE(자동 판정 대상 아님)과 MISSING(입력 누락)은
    상황이 정형적이라 템플릿으로 처리하고, 나머지만 LLM으로 생성한다.
    """
    if control.get("coverageLevel") == "NONE":
        return False
    if is_missing_input(control):
        return False
    return True


def render_template(control: dict[str, Any]) -> str:
    """템플릿 대상 항목의 문구 선택(NONE vs MISSING)."""
    if is_missing_input(control):
        return render_missing_template(control)
    return render_none_template(control)


def split_targets(
    controls: Iterable[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(템플릿 대상, LLM 대상)으로 분리."""
    template_targets, llm_targets = [], []
    for c in controls:
        (llm_targets if needs_llm(c) else template_targets).append(c)
    return template_targets, llm_targets


def build_explanations(
    controls: list[dict[str, Any]],
    rag_fn: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    """항목 리스트 → 설명 결과 리스트(controlId/explanationKo/explanationSource).

    rag_fn: LLM 대상 항목 리스트를 받아
            [{controlId, explanationKo}, ...]를 반환하는 함수(RAG 담당 구현).
            None이면 전부 FALLBACK 처리(RAG 미구현 상태에서도 동작).
    """
    template_targets, llm_targets = split_targets(controls)

    results: list[dict[str, Any]] = [
        {
            "controlId": c["controlId"],
            "explanationKo": render_template(c),
            "explanationSource": "TEMPLATE",
        }
        for c in template_targets
    ]

    rag_by_id: dict[str, str] = {}
    if rag_fn is not None and llm_targets:
        try:
            for r in rag_fn(llm_targets) or []:
                text = r.get("explanationKo")
                if r.get("controlId") and text:
                    rag_by_id[r["controlId"]] = text
        except Exception:  # RAG 실패는 폴백으로 흡수(판정 결과는 그대로 반환)
            rag_by_id = {}

    for c in llm_targets:
        text = rag_by_id.get(c["controlId"])
        if text:
            results.append(
                {
                    "controlId": c["controlId"],
                    "explanationKo": text,
                    "explanationSource": "LLM",
                }
            )
        else:
            results.append(
                {
                    "controlId": c["controlId"],
                    "explanationKo": render_fallback(c),
                    "explanationSource": "FALLBACK",
                }
            )
    return results


def merge_explanations(
    report: dict[str, Any], results: list[dict[str, Any]]
) -> dict[str, Any]:
    """설명 결과를 controlId 기준으로 보고서에 병합(제자리 수정).

    explanationKo·explanationSource 외의 키는 무시하므로,
    결과에 판정 필드가 섞여 있어도 반영되지 않는다.
    """
    by_id = {r["controlId"]: r for r in results if r.get("controlId")}
    for control in report.get("controls", []):
        r = by_id.get(control["controlId"])
        if not r:
            continue
        control["explanationKo"] = r.get("explanationKo")
        control["explanationSource"] = r.get("explanationSource")
    return report


def apply_explanations(
    report: dict[str, Any],
    rag_fn: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """보고서에 설명을 채워 반환(생성 + 병합 한 번에)."""
    results = build_explanations(report.get("controls", []), rag_fn=rag_fn)
    return merge_explanations(report, results)
