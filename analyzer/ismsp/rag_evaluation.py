"""RAG explanationKo 품질 평가용 모듈.

자동으로 판단 가능한 항목은 코드로 점검하고,
사람의 평가가 필요한 항목은 평가표 형태로 제공한다.

이 모듈은 판정 결과나 explanationKo를 수정하지 않는다.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .rag_validator import validate_explanation


@dataclass
class RagEvaluationResult:
    """한 통제항목의 RAG 설명 평가 결과."""

    control_id: str
    coverage_level: str
    status: str
    explanation_ko: str
    validation_passed: bool
    validation_violations: list[str]

    # 아래 점수는 사람이 직접 1~5점으로 평가
    factual_consistency: int | None = None
    groundedness: int | None = None
    completeness: int | None = None
    conciseness: int | None = None
    style_consistency: int | None = None
    actionability: int | None = None

    # 환각 여부는 검증 결과를 기반으로 자동 표시
    hallucination: bool = False
    review_comment: str = ""


HALLUCINATION_VIOLATIONS = {
    "UNSUPPORTED_RISK_TERM",
    "UNSUPPORTED_REGULATION_REFERENCE",
    "UNSUPPORTED_CERTAINTY",
    "STATUS_CONTRADICTION",
}


def evaluate_explanation(
    control: dict[str, Any],
    explanation: str,
) -> RagEvaluationResult:
    """단일 explanationKo에 대한 평가표를 생성한다."""

    violations = validate_explanation(
        control,
        explanation,
    )

    hallucination = any(
        violation in HALLUCINATION_VIOLATIONS
        for violation in violations
    )

    return RagEvaluationResult(
        control_id=str(control.get("controlId") or ""),
        coverage_level=str(
            control.get("coverageLevel") or ""
        ),
        status=str(control.get("status") or ""),
        explanation_ko=explanation,
        validation_passed=not violations,
        validation_violations=violations,
        hallucination=hallucination,
    )


def evaluate_explanations(
    controls: list[dict[str, Any]],
    explanations: list[dict[str, Any]],
) -> list[RagEvaluationResult]:
    """여러 통제항목의 설명을 한꺼번에 평가한다.

    explanations 입력 형식:
        [
            {
                "controlId": "2.5.5",
                "explanationKo": "설명 문장"
            }
        ]
    """

    explanation_by_control_id = {
        item.get("controlId"): item.get("explanationKo", "")
        for item in explanations
        if item.get("controlId")
    }

    results: list[RagEvaluationResult] = []

    for control in controls:
        control_id = control.get("controlId")

        if not control_id:
            continue

        explanation = explanation_by_control_id.get(
            control_id,
            "",
        )

        result = evaluate_explanation(
            control,
            explanation,
        )

        results.append(result)

    return results


def evaluation_results_to_dicts(
    results: list[RagEvaluationResult],
) -> list[dict[str, Any]]:
    """평가 결과를 JSON·CSV 저장이 쉬운 dict 형태로 변환한다."""

    return [
        asdict(result)
        for result in results
    ]