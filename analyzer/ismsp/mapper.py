"""ISMS-P 매퍼 — 엔진 report + 정적 매핑(YAML) → ISMS-P 보고서.

결정론(재현성): 네트워크·LLM·random·현재시각 미사용.
coverageLevel은 정적 매핑(YAML)에서 그대로. status/relatedRiskDetected/
inputAssessment만 런타임 산출. metadata(analyzedAt 등)는 외부 주입(판정 분리).
"""
from __future__ import annotations

import functools
import os
from typing import Any, Literal

import yaml

from .controls_101 import CONTROL_NAMES

CoverageLevel = Literal["FULL", "PARTIAL", "REFERENCE_ONLY", "NONE"]
Status = Literal["SATISFIED", "NEEDS_REVIEW", "INSUFFICIENT_EVIDENCE"]
InputState = Literal["AVAILABLE", "MISSING", "NOT_APPLICABLE"]
Role = Literal["PRIMARY", "REFERENCE"]

_YAML_PATH = os.path.join(os.path.dirname(__file__), "isms_p_2023.yaml")
_USAGE_MISSING_INPUTS = ["CloudTrail", "Access Advisor"]
# usage 기록은 제출됐으나 분석 대상(IaC 주체)과 하나도 매칭되지 않은 경우의 누락 입력 표기.
# API 헬퍼가 판별한 usage_state == "UNMATCHED"일 때만 쓰며, 사유·설명·화면·내보내기가 모두
# inputAssessment.missingInputs를 그대로 쓰므로 이 한 곳으로 구분된다.
_USAGE_UNMATCHED_INPUTS = ["분석 대상과 매칭되는 사용 기록"]
_USAGE_RISKY_PRIORITIES = ("CRITICAL_REMOVE", "REVIEW", "SCOPE_DOWN")


@functools.lru_cache(maxsize=1)
def load_mapping(path: str = _YAML_PATH) -> dict[str, Any]:
    """정적 매핑 YAML 로드(캐시). controlId → control 정의."""
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    return {c["controlId"]: c for c in doc["controls"]}


# ─────────────────────────────────────────────────────────
# 변환 헬퍼
# ─────────────────────────────────────────────────────────
def _to_finding(f: dict, role: Role) -> dict:
    """엔진 finding → ISMS-P Finding 스키마. REFERENCE는 trace 생략."""
    ev = f.get("evidence", {}) or {}
    return {
        "role": role,
        "id": f["id"],
        "rule": f["rule"],
        "titleKo": f.get("title"),
        "tier": f.get("tier"),
        "severity": f.get("severity"),
        "principal": f.get("principal"),
        "resources": list(f.get("resources", [])),
        "actions": list(f.get("actions", [])),
        "decisionTrace": (
            [
                {"check": t.get("check"), "passed": t.get("passed"), "detail": t.get("detail", "")}
                for t in f.get("decision_trace", [])
            ]
            if role == "PRIMARY"
            else []
        ),
        "evidence": {
            "standard": ev.get("standard"),
            "technique": ev.get("technique"),
            "sourceType": "static-kb",
        },
    }


def _collect_usage(usage_manifest: list[dict] | None) -> list[dict] | None:
    """usage_manifest에서 위험 신호(미사용/과다 권한) 수집. 입력 없으면 None."""
    if usage_manifest is None:
        return None
    return [u for u in usage_manifest if u.get("removalPriority") in _USAGE_RISKY_PRIORITIES]


def _assess_input(
    control: dict, usage_manifest: list[dict] | None, usage_state: str | None = None
) -> dict:
    cov = control["coverageLevel"]
    needs_usage = any(r["id"] == "D27-USAGE" for r in control.get("rules", []))
    if cov == "NONE":
        return {"state": "NOT_APPLICABLE", "missingInputs": []}
    if needs_usage and usage_manifest is None:
        missing = _USAGE_UNMATCHED_INPUTS if usage_state == "UNMATCHED" else _USAGE_MISSING_INPUTS
        return {"state": "MISSING", "missingInputs": list(missing)}
    return {"state": "AVAILABLE", "missingInputs": []}


def _decide_status(
    cov: CoverageLevel,
    has_primary: bool,
    has_ref: bool,
    input_state: InputState,
    usage_risky: list[dict] | None,
) -> tuple[Status, bool | None]:
    missing = input_state == "MISSING"
    if cov == "FULL":
        if missing:
            return "INSUFFICIENT_EVIDENCE", None
        if usage_risky is not None:  # D27-USAGE 기반 FULL(2.5.6)
            return ("NEEDS_REVIEW", True) if usage_risky else ("SATISFIED", False)
        return ("NEEDS_REVIEW", True) if has_primary else ("SATISFIED", False)
    if cov == "PARTIAL":
        if missing:
            return "INSUFFICIENT_EVIDENCE", None
        return ("NEEDS_REVIEW", True) if has_primary else ("INSUFFICIENT_EVIDENCE", False)
    if cov == "REFERENCE_ONLY":
        if missing:
            return "INSUFFICIENT_EVIDENCE", None
        if usage_risky is not None:  # 2.11.3
            return "INSUFFICIENT_EVIDENCE", bool(usage_risky)
        return "INSUFFICIENT_EVIDENCE", bool(has_ref)
    return "INSUFFICIENT_EVIDENCE", None  # NONE


def _total_risk_count(matched: list[dict], usage_risky: list[dict] | None) -> int:
    """PRIMARY matched 건수 + usage_risky 건수(항상 정확한 값, D27-USAGE 유무와 무관).

    autoScope.resultKo / judgmentReasonKo가 실제로 표시하는 숫자이며,
    D27-USAGE를 쓰지 않는 일반 detector 통제에서도 (usage 부분이 0으로 더해질 뿐)
    항상 계산된다 — 기존 동작과 동일.
    """
    n = len([m for m in matched if m["role"] == "PRIMARY"])
    if usage_risky is not None:
        n += len(usage_risky)
    return n


def _build_auto_scope(control: dict, input_state: InputState, n: int) -> dict | None:
    cov = control["coverageLevel"]
    if cov not in ("FULL", "PARTIAL"):
        return None
    rule_ids = sorted({r["id"] for r in control["rules"]})
    if input_state == "MISSING":
        result = "입력 부족으로 미실행"
    elif n:
        result = f"위반 {n}건 탐지"
    else:
        result = "위반 없음"
    return {
        "checkedKo": f"{control['controlNameKo']} 관련 IAM 관점 자동 점검",
        "detectorsUsed": rule_ids,
        "resultKo": result,
    }


def _reason(cov, status, ia, n: int) -> str:
    if ia["state"] == "MISSING":
        return f"판정에 필요한 입력({', '.join(ia['missingInputs'])})이 없어 판정 불가(fail-closed)."
    if status == "SATISFIED":
        return "관련 detector 실행 결과 위반 없음."
    if status == "NEEDS_REVIEW":
        return f"detector가 위반 {n}건 탐지."
    if cov == "PARTIAL":
        return "자동 확인 관점에서는 위반이 없으나 미분석 영역이 남아 항목 전체를 판정하지 않음."
    if cov == "REFERENCE_ONLY":
        return "참고 증적 제공 항목. 통제 판정은 담당자 검토 필요."
    return "자동 판정 대상이 아님(담당자 증적 확인 필요)."


# ─────────────────────────────────────────────────────────
# 항목 단위 매핑
# ─────────────────────────────────────────────────────────
def map_control(
    control: dict, findings_by_rule: dict[str, list], usage_manifest, usage_state: str | None = None
) -> dict:
    matched: list[dict] = []
    usage_risky = None

    for r in control["rules"]:
        rid = r["id"]
        if rid == "D27-USAGE":
            usage_risky = _collect_usage(usage_manifest)
        elif rid == "ALL-FINDINGS":
            for flist in findings_by_rule.values():
                matched.extend(_to_finding(f, "REFERENCE") for f in flist)
        else:
            matched.extend(_to_finding(f, r["role"]) for f in findings_by_rule.get(rid, []))

    ia = _assess_input(control, usage_manifest, usage_state)
    has_primary = any(m["role"] == "PRIMARY" for m in matched)
    has_ref = any(m["role"] == "REFERENCE" for m in matched)
    status, rrd = _decide_status(control["coverageLevel"], has_primary, has_ref, ia["state"], usage_risky)
    n = _total_risk_count(matched, usage_risky)

    return {
        "controlId": control["controlId"],
        "controlNameKo": control["controlNameKo"],
        "coverageLevel": control["coverageLevel"],
        "status": status,
        "relatedRiskDetected": rrd,
        "inputAssessment": ia,
        "autoScope": _build_auto_scope(control, ia["state"], n),
        "findings": matched,
        # D27-USAGE 기반 정확한 위반 건수(단일 소스, autoScope.resultKo/
        # judgmentReasonKo와 동일한 n). findings에 담기지 않는 위험까지 포함하므로
        # RAG·export가 findings.length 대신 이 값을 우선 참조한다.
        # D27-USAGE를 쓰지 않는 통제는 None(기존 findings.length 기반 동작 유지).
        "riskCount": n if usage_risky is not None else None,
        "judgmentReasonKo": _reason(control["coverageLevel"], status, ia, n),
        # SATISFIED(기준 충족)에는 개선 권고를 붙이지 않는다 — YAML의
        # remediationKo는 항목 단위 정적 문구라 위반 여부와 무관하게 존재하므로,
        # 런타임 판정(status)에 따라 여기서 게이팅해야 한다.
        "remediationKo": control.get("remediationKo") if status != "SATISFIED" else None,
        "manualCheckpoints": list(control.get("manualCheckpoints") or []),
        "requiredEvidence": list(control.get("requiredEvidence") or []),
        "relatedRegulations": control.get("relatedRegulations"),
        "explanationKo": None,  # RAG가 채움
        "explanationSource": None,  # RAG/템플릿 처리 단계에서 채움
    }


def _none_control(cid: str, name: str) -> dict:
    return {
        "controlId": cid,
        "controlNameKo": name,
        "coverageLevel": "NONE",
        "status": "INSUFFICIENT_EVIDENCE",
        "relatedRiskDetected": None,
        "inputAssessment": {"state": "NOT_APPLICABLE", "missingInputs": []},
        "autoScope": None,
        "findings": [],
        "riskCount": None,
        "judgmentReasonKo": "자동 판정 대상이 아님(담당자 증적 확인 필요).",
        "remediationKo": None,
        "manualCheckpoints": [],
        "requiredEvidence": [],
        "relatedRegulations": None,
        "explanationKo": None,
        "explanationSource": None,
    }


def _sort_key(control_id: str) -> list[int]:
    return [int(x) for x in control_id.split(".")]


def build_isms_p_report(
    report_json: dict,
    metadata: dict,
    usage_manifest: list[dict] | None = None,
    mapping: dict | None = None,
    usage_state: str | None = None,
) -> dict:
    """엔진 report + metadata → ISMS-P 보고서(dict).

    metadata: {analyzedAt, targetRepo, commitHash} — 외부 주입(결정론 분리).
    usage_manifest: 미사용 권한 리스트 or None(입력 없음).
    usage_state: None(미제공) 또는 "UNMATCHED"(제출됐으나 미매칭). usage_manifest가 None일 때만
        판정 사유(누락 입력 표기)를 구분하며, 판정(status)에는 영향이 없다.
    """
    mapping = mapping if mapping is not None else load_mapping()

    findings_by_rule: dict[str, list] = {}
    for f in report_json.get("findings", []):
        findings_by_rule.setdefault(f["rule"], []).append(f)

    controls = [
        map_control(c, findings_by_rule, usage_manifest, usage_state) for c in mapping.values()
    ]
    for cid in sorted(set(CONTROL_NAMES) - set(mapping), key=_sort_key):
        controls.append(_none_control(cid, CONTROL_NAMES[cid]))

    controls.sort(key=lambda c: _sort_key(c["controlId"]))
    return {"metadata": metadata, "controls": controls}
