"""RAG explanationKo 품질 평가 모듈 테스트."""

from analyzer.ismsp.rag_evaluation import (
    evaluate_explanation,
    evaluate_explanations,
    evaluation_results_to_dicts,
)


def _base_control() -> dict:
    """테스트에 공통으로 사용할 기본 control."""

    return {
        "controlId": "2.10.3",
        "coverageLevel": "PARTIAL",
        "status": "NEEDS_REVIEW",
        "relatedRiskDetected": True,
        "inputAssessment": {
            "state": "AVAILABLE",
            "missingInputs": [],
        },
        "findings": [
            {
                "rule": "S3-PUBLIC",
                "titleKo": "S3 버킷 공개 노출",
                "severity": "high",
            }
        ],
        "relatedRegulations": None,
    }


def test_valid_explanation_passes_evaluation() -> None:
    """정상 설명은 검증을 통과하고 환각이 없어야 한다."""

    control = _base_control()

    explanation = (
        "자동 점검 범위에서 S3 버킷 공개 노출이 확인되어 "
        "조치가 필요합니다. 나머지 영역은 담당자 검토가 필요합니다."
    )

    result = evaluate_explanation(
        control,
        explanation,
    )

    assert result.control_id == "2.10.3"
    assert result.coverage_level == "PARTIAL"
    assert result.status == "NEEDS_REVIEW"
    assert result.validation_passed is True
    assert result.validation_violations == []
    assert result.hallucination is False


def test_unsupported_risk_is_marked_as_hallucination() -> None:
    """원본 finding에 없는 위험은 환각으로 표시해야 한다."""

    control = _base_control()

    explanation = (
        "S3 버킷 공개 노출과 자격증명 탈취 위험이 확인되었습니다. "
        "나머지 영역은 담당자 검토가 필요합니다."
    )

    result = evaluate_explanation(
        control,
        explanation,
    )

    assert result.validation_passed is False
    assert "UNSUPPORTED_RISK_TERM" in result.validation_violations
    assert result.hallucination is True


def test_status_contradiction_is_marked_as_hallucination() -> None:
    """원본 판정과 반대되는 설명은 환각으로 표시해야 한다."""

    control = _base_control()
    control["coverageLevel"] = "FULL"
    control["status"] = "SATISFIED"
    control["relatedRiskDetected"] = False
    control["findings"] = []

    explanation = "위반이 확인되어 조치가 필요합니다."

    result = evaluate_explanation(
        control,
        explanation,
    )

    assert result.validation_passed is False
    assert "STATUS_CONTRADICTION" in result.validation_violations
    assert result.hallucination is True


def test_empty_explanation_fails_without_hallucination() -> None:
    """빈 설명은 실패하지만 내용 환각으로 분류하지 않는다."""

    control = _base_control()

    result = evaluate_explanation(
        control,
        "",
    )

    assert result.validation_passed is False
    assert "EMPTY_EXPLANATION" in result.validation_violations
    assert result.hallucination is False


def test_manual_score_fields_are_initially_none() -> None:
    """사람이 평가할 점수 필드는 처음에는 비어 있어야 한다."""

    control = _base_control()

    explanation = (
        "자동 점검 범위에서 S3 버킷 공개 노출이 확인되어 "
        "조치가 필요합니다. 나머지 영역은 담당자 검토가 필요합니다."
    )

    result = evaluate_explanation(
        control,
        explanation,
    )

    assert result.factual_consistency is None
    assert result.groundedness is None
    assert result.completeness is None
    assert result.conciseness is None
    assert result.style_consistency is None
    assert result.actionability is None
    assert result.review_comment == ""


def test_multiple_explanations_are_matched_by_control_id() -> None:
    """여러 설명은 controlId를 기준으로 원본 항목과 연결해야 한다."""

    controls = [
        _base_control(),
        {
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
        },
    ]

    explanations = [
        {
            "controlId": "2.6.3",
            "explanationKo": (
                "자동 점검 결과 관련 위반이 발견되지 않았습니다."
            ),
        },
        {
            "controlId": "2.10.3",
            "explanationKo": (
                "자동 점검 범위에서 S3 버킷 공개 노출이 확인되어 "
                "조치가 필요합니다. 담당자 검토가 필요합니다."
            ),
        },
    ]

    results = evaluate_explanations(
        controls,
        explanations,
    )

    assert len(results) == 2

    result_by_id = {
        result.control_id: result
        for result in results
    }

    assert result_by_id["2.10.3"].validation_passed is True
    assert result_by_id["2.6.3"].validation_passed is True


def test_missing_explanation_is_evaluated_as_empty() -> None:
    """설명 결과가 누락되면 빈 설명으로 평가해야 한다."""

    controls = [_base_control()]
    explanations: list[dict] = []

    results = evaluate_explanations(
        controls,
        explanations,
    )

    assert len(results) == 1
    assert results[0].control_id == "2.10.3"
    assert results[0].validation_passed is False
    assert "EMPTY_EXPLANATION" in results[0].validation_violations


def test_evaluation_results_can_be_converted_to_dicts() -> None:
    """평가 결과는 JSON·CSV 저장이 가능한 dict로 변환돼야 한다."""

    control = _base_control()

    result = evaluate_explanation(
        control,
        (
            "자동 점검 범위에서 S3 버킷 공개 노출이 확인되어 "
            "조치가 필요합니다. 담당자 검토가 필요합니다."
        ),
    )

    converted = evaluation_results_to_dicts([result])

    assert len(converted) == 1
    assert converted[0]["control_id"] == "2.10.3"
    assert converted[0]["validation_passed"] is True
    assert converted[0]["hallucination"] is False
    assert converted[0]["factual_consistency"] is None