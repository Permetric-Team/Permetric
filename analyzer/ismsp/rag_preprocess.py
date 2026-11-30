"""RAG 설명 생성 전에 findings를 정제하는 모듈.

역할:
- 원본 control을 수정하지 않고 설명 생성용 복사본을 만든다.
- 중복 finding을 제거한다.
- role, tier, severity, decisionTrace, evidence 기준으로 정렬한다.
- 설명 생성에 필요한 finding 개수를 제한한다.

결정론:
- 네트워크, 랜덤, 현재 시간을 사용하지 않는다.
- 동일 입력에는 항상 동일한 결과를 반환한다.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any


MAX_FINDINGS_FOR_EXPLANATION = 5

ROLE_PRIORITY = {
    "PRIMARY": 2,
    "REFERENCE": 1,
}

TIER_PRIORITY = {
    "CONFIRMED": 2,
    "POTENTIAL": 1,
}

SEVERITY_PRIORITY = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


def _normalize_list(value: Any) -> tuple[str, ...]:
    """리스트 값을 정렬된 문자열 튜플로 변환한다."""

    if not isinstance(value, list):
        return ()

    return tuple(
        sorted(
            str(item)
            for item in value
        )
    )


def _finding_identity(
    finding: dict[str, Any],
) -> tuple[Any, ...]:
    """중복 판단에 사용할 결정론적 식별값을 만든다."""

    finding_id = finding.get("id")

    if finding_id:
        return ("id", str(finding_id))

    return (
        "content",
        finding.get("rule"),
        finding.get("principal"),
        _normalize_list(finding.get("resources")),
        _normalize_list(finding.get("actions")),
    )


def remove_duplicate_findings(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """동일한 finding이 반복되면 최초 항목 하나만 남긴다."""

    seen: set[tuple[Any, ...]] = set()
    result: list[dict[str, Any]] = []

    for finding in findings:
        key = _finding_identity(finding)

        if key in seen:
            continue

        seen.add(key)
        result.append(finding)

    return result


def calculate_finding_priority(
    finding: dict[str, Any],
) -> tuple[int, int, int, int, int, str]:
    """finding 정렬에 사용할 우선순위 값을 반환한다.

    마지막 rule 문자열은 모든 점수가 같은 경우에도
    항상 같은 순서가 나오도록 만드는 결정론적 tie-breaker다.
    """

    role_score = ROLE_PRIORITY.get(
        str(finding.get("role") or "").upper(),
        0,
    )

    tier_score = TIER_PRIORITY.get(
        str(finding.get("tier") or "").upper(),
        0,
    )

    severity_score = SEVERITY_PRIORITY.get(
        str(finding.get("severity") or "").lower(),
        0,
    )

    decision_trace_score = (
        1
        if finding.get("decisionTrace")
        else 0
    )

    evidence = finding.get("evidence") or {}
    evidence_score = (
        1
        if evidence.get("standard")
        else 0
    )

    rule_name = str(finding.get("rule") or "")

    return (
        role_score,
        tier_score,
        severity_score,
        decision_trace_score,
        evidence_score,
        rule_name,
    )


def sort_findings(
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """설명에 중요한 finding을 앞쪽에 배치한다."""

    return sorted(
        findings,
        key=calculate_finding_priority,
        reverse=True,
    )


def limit_findings(
    findings: list[dict[str, Any]],
    max_findings: int = MAX_FINDINGS_FOR_EXPLANATION,
) -> list[dict[str, Any]]:
    """설명 생성에 전달할 finding 수를 제한한다."""

    if max_findings < 1:
        return []

    return findings[:max_findings]


def preprocess_control(
    control: dict[str, Any],
) -> dict[str, Any]:
    """원본을 보존하면서 설명 생성용 control 복사본을 반환한다."""

    prepared_control = deepcopy(control)
    findings = prepared_control.get("findings") or []

    findings = remove_duplicate_findings(findings)
    findings = sort_findings(findings)
    findings = limit_findings(findings)

    prepared_control["findings"] = findings
    return prepared_control