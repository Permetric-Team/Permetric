"""RAG finding 전처리 모듈 테스트."""

from copy import deepcopy

from analyzer.ismsp.rag_preprocess import (
    limit_findings,
    preprocess_control,
    remove_duplicate_findings,
    sort_findings,
)


def _finding(
    *,
    finding_id: str,
    role: str,
    tier: str,
    severity: str,
    rule: str,
    decision_trace: list | None = None,
    standard: str | None = None,
) -> dict:
    """테스트용 finding 생성."""

    return {
        "id": finding_id,
        "role": role,
        "tier": tier,
        "severity": severity,
        "rule": rule,
        "principal": "test-principal",
        "resources": ["*"],
        "actions": ["test:*"],
        "decisionTrace": decision_trace or [],
        "evidence": {
            "standard": standard,
        },
    }


def test_duplicate_finding_id_is_removed() -> None:
    """같은 id의 finding은 한 번만 남아야 한다."""

    first = _finding(
        finding_id="F-001",
        role="PRIMARY",
        tier="CONFIRMED",
        severity="high",
        rule="S3-PUBLIC",
    )

    duplicate = deepcopy(first)

    result = remove_duplicate_findings(
        [first, duplicate]
    )

    assert len(result) == 1
    assert result[0]["id"] == "F-001"


def test_primary_is_sorted_before_reference() -> None:
    """PRIMARY가 REFERENCE보다 앞에 와야 한다."""

    reference = _finding(
        finding_id="F-REFERENCE",
        role="REFERENCE",
        tier="CONFIRMED",
        severity="critical",
        rule="CRED-THEFT",
    )

    primary = _finding(
        finding_id="F-PRIMARY",
        role="PRIMARY",
        tier="CONFIRMED",
        severity="high",
        rule="S3-PUBLIC",
    )

    result = sort_findings(
        [reference, primary]
    )

    assert result[0]["id"] == "F-PRIMARY"


def test_confirmed_is_sorted_before_potential() -> None:
    """같은 role에서는 CONFIRMED가 POTENTIAL보다 앞에 와야 한다."""

    potential = _finding(
        finding_id="F-POTENTIAL",
        role="PRIMARY",
        tier="POTENTIAL",
        severity="critical",
        rule="PRIVESC-POLICY",
    )

    confirmed = _finding(
        finding_id="F-CONFIRMED",
        role="PRIMARY",
        tier="CONFIRMED",
        severity="high",
        rule="SERVICE-ADMIN",
    )

    result = sort_findings(
        [potential, confirmed]
    )

    assert result[0]["id"] == "F-CONFIRMED"


def test_higher_severity_is_sorted_first() -> None:
    """role과 tier가 같으면 높은 severity가 앞에 와야 한다."""

    medium = _finding(
        finding_id="F-MEDIUM",
        role="PRIMARY",
        tier="CONFIRMED",
        severity="medium",
        rule="RULE-MEDIUM",
    )

    critical = _finding(
        finding_id="F-CRITICAL",
        role="PRIMARY",
        tier="CONFIRMED",
        severity="critical",
        rule="RULE-CRITICAL",
    )

    result = sort_findings(
        [medium, critical]
    )

    assert result[0]["id"] == "F-CRITICAL"


def test_decision_trace_is_preferred() -> None:
    """기타 조건이 같으면 decisionTrace가 있는 finding을 우선한다."""

    without_trace = _finding(
        finding_id="F-NO-TRACE",
        role="PRIMARY",
        tier="CONFIRMED",
        severity="high",
        rule="SAME-RULE",
    )

    with_trace = _finding(
        finding_id="F-WITH-TRACE",
        role="PRIMARY",
        tier="CONFIRMED",
        severity="high",
        rule="SAME-RULE",
        decision_trace=[
            {
                "check": "Effect=Allow",
                "passed": True,
            }
        ],
    )

    result = sort_findings(
        [without_trace, with_trace]
    )

    assert result[0]["id"] == "F-WITH-TRACE"


def test_findings_are_limited_to_five() -> None:
    """설명 생성용 finding은 기본 최대 5개로 제한한다."""

    findings = [
        _finding(
            finding_id=f"F-{index}",
            role="PRIMARY",
            tier="CONFIRMED",
            severity="high",
            rule=f"RULE-{index}",
        )
        for index in range(10)
    ]

    result = limit_findings(findings)

    assert len(result) == 5


def test_preprocess_does_not_modify_original_control() -> None:
    """전처리 과정에서 원본 판정 결과를 수정하면 안 된다."""

    control = {
        "controlId": "2.10.2",
        "status": "NEEDS_REVIEW",
        "coverageLevel": "PARTIAL",
        "relatedRiskDetected": True,
        "findings": [
            _finding(
                finding_id="F-001",
                role="REFERENCE",
                tier="CONFIRMED",
                severity="high",
                rule="S3-PUBLIC",
            ),
            _finding(
                finding_id="F-002",
                role="PRIMARY",
                tier="CONFIRMED",
                severity="critical",
                rule="ADMIN-WILDCARD",
            ),
        ],
    }

    original = deepcopy(control)

    prepared = preprocess_control(control)

    assert control == original
    assert prepared is not control
    assert prepared["findings"] is not control["findings"]
    assert prepared["findings"][0]["id"] == "F-002"


def test_preprocess_is_deterministic() -> None:
    """동일 입력은 여러 번 실행해도 동일 결과를 반환해야 한다."""

    control = {
        "controlId": "2.10.2",
        "findings": [
            _finding(
                finding_id="F-002",
                role="PRIMARY",
                tier="CONFIRMED",
                severity="high",
                rule="S3-PUBLIC",
            ),
            _finding(
                finding_id="F-001",
                role="PRIMARY",
                tier="CONFIRMED",
                severity="critical",
                rule="ADMIN-WILDCARD",
            ),
        ],
    }

    results = [
        preprocess_control(control)
        for _ in range(5)
    ]

    assert all(
        result == results[0]
        for result in results
    )