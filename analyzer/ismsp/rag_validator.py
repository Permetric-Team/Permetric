"""RAG explanationKo 검증 모듈.

생성된 설명이 기존 ISMS-P 판정과 모순되지 않는지 검사한다.
이 모듈은 판정 결과를 수정하지 않고, 검증 결과만 반환한다.
"""

from __future__ import annotations

import re
from typing import Any


MAX_EXPLANATION_LENGTH = 500

# 근거 없이 사용하면 안 되는 지나친 확정 표현
UNSAFE_CERTAINTY_PHRASES = (
    "완전히 안전",
    "모든 요구사항을 충족",
    "추가 검토가 필요하지 않",
    "위험이 전혀 없",
)

# 담당자 확인 필요 의미로 인정할 표현
MANUAL_REVIEW_PHRASES = (
    "담당자 검토",
    "담당자 확인",
    "추가 검토",
    "추가 확인",
)

# 각 detector rule이 설명에서 사용할 수 있는 위험 표현
RULE_RISK_KEYWORDS = {
    "ADMIN-WILDCARD": (
        "전체 관리자 권한",
        "관리자 권한",
        "와일드카드 권한",
        "전권",
    ),
    "SERVICE-ADMIN": (
        "서비스 관리자 권한",
        "서비스 전체 권한",
        "관리자 권한",
        "와일드카드 권한",
    ),
    "S3-PUBLIC": (
        "S3 버킷 공개",
        "공개 S3",
        "공개 버킷",
        "익명 접근",
        "공개 노출",
    ),
    "CRED-THEFT": (
        "자격증명 탈취",
        "액세스 키 생성",
        "계정 탈취",
    ),
    "PRIVESC-PASSROLE": (
        "PassRole",
        "권한 상승",
        "역할 권한 탈취",
    ),
    "PRIVESC-POLICY": (
        "정책 조작",
        "권한 상승",
        "정책 변경",
    ),
    "REACH-ASSUME-ADMIN": (
        "AssumeRole",
        "관리자 역할 도달",
        "권한 상승 경로",
    ),
    "TRUST-PUBLIC": (
        "공개 신뢰 정책",
        "외부 AssumeRole",
        "공개 Principal",
    ),
}

# findings에 관련 rule이 없을 때 등장하면 안 되는 표현
GLOBAL_RISK_KEYWORDS = {
    keyword
    for keywords in RULE_RISK_KEYWORDS.values()
    for keyword in keywords
}


def validate_explanation(
    control: dict[str, Any],
    explanation: str,
) -> list[str]:
    """설명 검증 후 발견된 오류 코드 목록을 반환한다.

    반환값이 빈 리스트이면 정상이다.

    예:
        []                                -> 정상
        ["EMPTY_EXPLANATION"]             -> 비정상
        ["MISSING_MANUAL_REVIEW"]         -> 비정상
        ["UNSUPPORTED_RISK_TERM"]         -> 비정상
        ["UNSUPPORTED_REGULATION_REFERENCE"] -> 비정상
    """

    violations: list[str] = []

    violations.extend(_validate_basic_format(explanation))
    violations.extend(_validate_status(control, explanation))
    violations.extend(_validate_coverage(control, explanation))
    violations.extend(_validate_risk(control, explanation))
    violations.extend(_validate_input_state(control, explanation))
    violations.extend(
        _validate_supported_risk_terms(
            control,
            explanation,
        )
    )
    violations.extend(
        _validate_regulation_references(
            control,
            explanation,
        )
    )

    return violations


def _validate_basic_format(
    explanation: str,
) -> list[str]:
    """빈 문장과 지나치게 긴 문장을 검사한다."""

    violations: list[str] = []

    if not explanation or not explanation.strip():
        violations.append("EMPTY_EXPLANATION")
        return violations

    if len(explanation) > MAX_EXPLANATION_LENGTH:
        violations.append("EXPLANATION_TOO_LONG")

    return violations


def _validate_status(
    control: dict[str, Any],
    explanation: str,
) -> list[str]:
    """status와 설명 내용이 서로 반대인지 검사한다."""

    violations: list[str] = []
    status = control.get("status")

    # 충족 판정인데 위반·조치 필요라고 쓰면 모순
    if status == "SATISFIED":
        contradiction_phrases = (
            "위반이 확인",
            "위반이 탐지",
            "조치가 필요",
            "미충족",
        )

        if any(
            phrase in explanation
            for phrase in contradiction_phrases
        ):
            violations.append("STATUS_CONTRADICTION")

    # 검토 또는 근거 부족 상태인데 완전히 안전하다고 단정하면 안 됨
    if status in {
        "NEEDS_REVIEW",
        "INSUFFICIENT_EVIDENCE",
    }:
        if any(
            phrase in explanation
            for phrase in UNSAFE_CERTAINTY_PHRASES
        ):
            violations.append("UNSUPPORTED_CERTAINTY")

    return violations


def _validate_coverage(
    control: dict[str, Any],
    explanation: str,
) -> list[str]:
    """PARTIAL·REFERENCE_ONLY의 담당자 검토 문구를 검사한다."""

    violations: list[str] = []
    coverage = control.get("coverageLevel")

    if coverage in {"PARTIAL", "REFERENCE_ONLY"}:
        has_review_notice = any(
            phrase in explanation
            for phrase in MANUAL_REVIEW_PHRASES
        )

        if not has_review_notice:
            violations.append("MISSING_MANUAL_REVIEW")

    return violations


def _validate_risk(
    control: dict[str, Any],
    explanation: str,
) -> list[str]:
    """relatedRiskDetected의 true·false·null 의미를 검사한다."""

    violations: list[str] = []
    risk = control.get("relatedRiskDetected")

    # null은 위험이 없다는 뜻이 아니라 탐지를 수행하지 못했다는 뜻
    if risk is None:
        false_safe_phrases = (
            "위험 신호가 없습니다",
            "위험이 없습니다",
            "위반이 없습니다",
            "안전합니다",
        )

        if any(
            phrase in explanation
            for phrase in false_safe_phrases
        ):
            violations.append("NULL_RISK_TREATED_AS_SAFE")

    return violations


def _validate_input_state(
    control: dict[str, Any],
    explanation: str,
) -> list[str]:
    """필요 입력이 없는 경우 그 사실을 설명했는지 검사한다."""

    violations: list[str] = []

    input_assessment = control.get("inputAssessment") or {}
    state = input_assessment.get("state")

    if state == "MISSING":
        missing_input_phrases = (
            "입력",
            "데이터",
            "근거",
            "연동",
        )

        explains_missing_input = any(
            phrase in explanation
            for phrase in missing_input_phrases
        )

        if not explains_missing_input:
            violations.append("MISSING_INPUT_NOT_EXPLAINED")

    return violations


def _validate_supported_risk_terms(
    control: dict[str, Any],
    explanation: str,
) -> list[str]:
    """원본 findings에 없는 위험 유형을 설명이 언급하는지 검사한다."""

    violations: list[str] = []

    findings = control.get("findings") or []

    # 원본 findings에 실제로 존재하는 rule
    allowed_rules = {
        finding.get("rule")
        for finding in findings
        if finding.get("rule")
    }

    # 현재 항목에서 사용할 수 있는 위험 표현
    allowed_keywords: set[str] = set()

    for rule in allowed_rules:
        allowed_keywords.update(
            RULE_RISK_KEYWORDS.get(rule, ())
        )

    # 설명에 실제로 등장한 위험 표현 확인
    mentioned_keywords = {
        keyword
        for keyword in GLOBAL_RISK_KEYWORDS
        if keyword in explanation
    }

    # 설명에 등장했지만 현재 findings가 허용하지 않은 표현
    unsupported_keywords = mentioned_keywords - allowed_keywords

    if unsupported_keywords:
        violations.append("UNSUPPORTED_RISK_TERM")

    return violations


def _validate_regulation_references(
    control: dict[str, Any],
    explanation: str,
) -> list[str]:
    """원본에 없는 법령 조항을 설명이 생성했는지 검사한다."""

    violations: list[str] = []

    # 설명에서 '제29조', '제 29 조' 등의 조항 표현 추출
    mentioned_articles = set(
        re.findall(r"제\s*\d+\s*조", explanation)
    )

    # 설명에 법령 조항이 없으면 정상
    if not mentioned_articles:
        return violations

    related_regulations = control.get("relatedRegulations") or []

    # 원본에 법령 정보가 없는데 설명에서 조항을 언급하면 환각
    if not related_regulations:
        violations.append("UNSUPPORTED_REGULATION_REFERENCE")
        return violations

    regulation_text = " ".join(
        str(regulation)
        for regulation in related_regulations
    )

    # 띄어쓰기 차이를 제거해 비교
    normalized_regulation_text = regulation_text.replace(" ", "")

    unsupported_articles = {
        article
        for article in mentioned_articles
        if article.replace(" ", "")
        not in normalized_regulation_text
    }

    if unsupported_articles:
        violations.append("UNSUPPORTED_REGULATION_REFERENCE")

    return violations