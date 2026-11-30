"""RAG explanationKo 검증기 테스트."""

from analyzer.ismsp.rag_validator import validate_explanation


def _base_control() -> dict:
    """테스트에 공통으로 사용할 기본 control."""

    return {
        "controlId": "2.6.3",
        "coverageLevel": "FULL",
        "status": "SATISFIED",
        "relatedRiskDetected": False,
        "inputAssessment": {
            "state": "AVAILABLE",
            "missingInputs": [],
        },
        "findings": [],
        "relatedRegulations": None,
    }


def test_valid_satisfied_explanation() -> None:
    """SATISFIED 판정과 정상 문장이면 오류가 없어야 한다."""

    control = _base_control()

    explanation = (
        "자동 점검 결과 관련 위반이 발견되지 않았습니다. "
        "자동 점검 범위에서 검사를 수행했으며 위반 사항은 없습니다."
    )

    violations = validate_explanation(
        control,
        explanation,
    )

    assert violations == []


def test_empty_explanation_is_rejected() -> None:
    """빈 설명은 오류로 처리해야 한다."""

    control = _base_control()

    violations = validate_explanation(
        control,
        "",
    )

    assert "EMPTY_EXPLANATION" in violations


def test_satisfied_status_cannot_claim_violation() -> None:
    """SATISFIED인데 위반·조치 필요라고 쓰면 안 된다."""

    control = _base_control()

    explanation = "위반이 확인되어 조치가 필요합니다."

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "STATUS_CONTRADICTION" in violations


def test_partial_requires_manual_review_notice() -> None:
    """PARTIAL 설명에는 담당자 검토 의미가 반드시 있어야 한다."""

    control = _base_control()
    control["coverageLevel"] = "PARTIAL"
    control["status"] = "INSUFFICIENT_EVIDENCE"

    explanation = "자동 점검 범위에서는 위반이 발견되지 않았습니다."

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "MISSING_MANUAL_REVIEW" in violations


def test_partial_with_manual_review_notice_is_valid() -> None:
    """PARTIAL 설명에 담당자 검토 문구가 있으면 정상이다."""

    control = _base_control()
    control["coverageLevel"] = "PARTIAL"
    control["status"] = "INSUFFICIENT_EVIDENCE"

    explanation = (
        "자동 점검 범위에서는 위반이 발견되지 않았으나, "
        "나머지 영역은 담당자 검토가 필요합니다."
    )

    violations = validate_explanation(
        control,
        explanation,
    )

    assert violations == []


def test_null_risk_cannot_be_described_as_safe() -> None:
    """risk=null은 위험 없음이 아니라 탐지 미수행 상태다."""

    control = _base_control()
    control["status"] = "INSUFFICIENT_EVIDENCE"
    control["relatedRiskDetected"] = None
    control["inputAssessment"] = {
        "state": "MISSING",
        "missingInputs": ["CloudTrail"],
    }

    explanation = "위험이 없습니다."

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "NULL_RISK_TREATED_AS_SAFE" in violations


def test_missing_input_must_be_explained() -> None:
    """입력 누락 상태에서는 입력 부족 사실을 설명해야 한다."""

    control = _base_control()
    control["status"] = "INSUFFICIENT_EVIDENCE"
    control["relatedRiskDetected"] = None
    control["inputAssessment"] = {
        "state": "MISSING",
        "missingInputs": ["CloudTrail"],
    }

    explanation = "현재 자동 판정을 수행하지 못했습니다."

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "MISSING_INPUT_NOT_EXPLAINED" in violations


def test_missing_input_explanation_is_valid() -> None:
    """입력 부족 사실을 설명하면 정상이다."""

    control = _base_control()
    control["status"] = "INSUFFICIENT_EVIDENCE"
    control["relatedRiskDetected"] = None
    control["inputAssessment"] = {
        "state": "MISSING",
        "missingInputs": ["CloudTrail"],
    }

    explanation = (
        "판정에 필요한 입력 데이터가 없어 "
        "자동 판정을 수행하지 못했습니다."
    )

    violations = validate_explanation(
        control,
        explanation,
    )

    assert violations == []


def test_supported_risk_term_is_valid() -> None:
    """원본 finding에 존재하는 위험 표현은 허용해야 한다."""

    control = _base_control()
    control["status"] = "NEEDS_REVIEW"
    control["relatedRiskDetected"] = True
    control["findings"] = [
        {
            "rule": "S3-PUBLIC",
            "titleKo": "S3 버킷 공개 노출",
        }
    ]

    explanation = (
        "자동 점검에서 S3 버킷 공개 노출이 확인되어 "
        "조치가 필요합니다."
    )

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "UNSUPPORTED_RISK_TERM" not in violations


def test_service_admin_term_is_valid() -> None:
    """SERVICE-ADMIN의 관리자 권한 표현을 허용해야 한다."""

    control = _base_control()
    control["status"] = "NEEDS_REVIEW"
    control["relatedRiskDetected"] = True
    control["findings"] = [
        {
            "rule": "SERVICE-ADMIN",
            "titleKo": "서비스 관리자 권한(s3:*)",
        }
    ]

    explanation = (
        "서비스 관리자 권한이 확인되어 조치가 필요합니다."
    )

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "UNSUPPORTED_RISK_TERM" not in violations


def test_unsupported_risk_term_is_rejected() -> None:
    """원본 finding에 없는 위험을 언급하면 오류로 처리해야 한다."""

    control = _base_control()
    control["status"] = "NEEDS_REVIEW"
    control["relatedRiskDetected"] = True
    control["findings"] = [
        {
            "rule": "S3-PUBLIC",
            "titleKo": "S3 버킷 공개 노출",
        }
    ]

    explanation = (
        "S3 공개 위험과 함께 "
        "자격증명 탈취 위험도 확인되었습니다."
    )

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "UNSUPPORTED_RISK_TERM" in violations


def test_no_findings_cannot_claim_specific_risk() -> None:
    """findings가 비어 있는데 구체적인 위험을 말하면 안 된다."""

    control = _base_control()
    control["status"] = "INSUFFICIENT_EVIDENCE"
    control["findings"] = []

    explanation = "관리자 권한과 공개 버킷 위험이 확인되었습니다."

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "UNSUPPORTED_RISK_TERM" in violations


def test_supported_regulation_reference_is_valid() -> None:
    """원본에 존재하는 법령 조항은 설명에서 사용할 수 있다."""

    control = _base_control()
    control["relatedRegulations"] = [
        "개인정보 보호법 제29조(안전조치의무)"
    ]

    explanation = (
        "개인정보 보호법 제29조와 관련하여 "
        "현재 자동 점검 결과를 확인할 수 있습니다."
    )

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "UNSUPPORTED_REGULATION_REFERENCE" not in violations


def test_unknown_regulation_reference_is_rejected() -> None:
    """원본에 없는 법령 조항을 언급하면 오류로 처리한다."""

    control = _base_control()
    control["status"] = "NEEDS_REVIEW"
    control["relatedRegulations"] = [
        "개인정보 보호법 제29조(안전조치의무)"
    ]

    explanation = (
        "개인정보 보호법 제99조에 따라 "
        "추가적인 확인이 필요합니다."
    )

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "UNSUPPORTED_REGULATION_REFERENCE" in violations


def test_regulation_reference_without_source_is_rejected() -> None:
    """관련 법령 데이터가 없는데 조항을 생성하면 안 된다."""

    control = _base_control()
    control["status"] = "NEEDS_REVIEW"
    control["relatedRegulations"] = None

    explanation = (
        "개인정보 보호법 제29조에 따라 "
        "추가 검토가 필요합니다."
    )

    violations = validate_explanation(
        control,
        explanation,
    )

    assert "UNSUPPORTED_REGULATION_REFERENCE" in violations