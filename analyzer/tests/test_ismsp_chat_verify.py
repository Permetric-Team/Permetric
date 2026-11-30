"""검증 게이트 G0~G9 테스트(ADR D-28 v5 §7).

이 파일이 이 프로젝트에서 가장 중요한 안전 테스트다. 게이트가 뚫리면
근거 없는 사실 진술이 사용자에게 도달한다.

핵심 성질: **게이트는 질문을 보지 않는다.** 문장과 근거만 본다.
그래서 답변 범위를 넓혀도 안전성이 희석되지 않는다.
"""
from __future__ import annotations

import pytest

from analyzer.ismsp.chat_verify import (
    DISCLOSURE_KO,
    Claim,
    Ledger,
    downgrade_absence,
    extract_entities,
    extract_numbers,
    verify,
)


def _ledger(**results) -> Ledger:
    ledger = Ledger()
    for tool, result in results.items():
        ledger.add_tool_call(tool, {}, result)
    return ledger


def _eid(tool: str) -> str:
    return f"tool:{tool}()"


FINDING = {
    "findingId": "ADMIN-WILDCARD-0b505244",
    "rule": "ADMIN-WILDCARD",
    "titleKo": "전체 관리자 권한",
    "severity": "critical",
    "tier": "CONFIRMED",
    "principal": "aws_iam_role.god_mode",
    "file": "iam.tf",
    "actions": ["*"],
    "exhaustive": True,
}
AGGREGATE = {
    "dimension": "rule",
    "counts": {"ADMIN-WILDCARD": 1},
    "universe": ["ADMIN-WILDCARD", "S3-PUBLIC"],
    "notFound": ["S3-PUBLIC"],
    "total": 1,
    "exhaustive": True,
}
SEARCH = {"items": [{"id": "ADMIN-WILDCARD-0b505244"}], "exhaustive": False}


# ─────────────────────────────────────────────────────────────
# 추출기
# ─────────────────────────────────────────────────────────────


def test_entity_extraction():
    kinds = dict((v, k) for k, v in extract_entities(
        "arn:aws:s3:::bucket 에서 s3:GetObject 를 iam.tf 의 "
        "aws_iam_role.god_mode 가 씁니다. ADMIN-WILDCARD 2.5.5"
    ))
    assert kinds["arn:aws:s3:::bucket"] == "arn"
    assert kinds["s3:GetObject"] == "action"
    assert kinds["iam.tf"] == "file"
    assert kinds["aws_iam_role.god_mode"] == "tf_address"
    assert kinds["ADMIN-WILDCARD"] == "rule_id"
    assert kinds["2.5.5"] == "control_id"


def test_number_extraction_ignores_identifiers():
    """통제 ID(2.5.5)의 숫자가 수치로 오인되면 G3 가 오작동한다."""
    assert extract_numbers("2.5.5 항목에서 위반 7건") == ["7"]
    assert "2" not in extract_numbers("ADMIN-WILDCARD-0b505244 는 1건")


# ─────────────────────────────────────────────────────────────
# G0 · G1 — 근거 존재와 무결성
# ─────────────────────────────────────────────────────────────


def test_g0_rejects_uncited_fact():
    """근거 ID 가 없는 사실 주장은 통과할 수 없다."""
    result = verify([Claim("FACT", "위반이 3건 있습니다.")], Ledger())
    assert not result.kept
    assert "G0" in result.claims[0].failed_gates


def test_g0_rejects_fabricated_evidence_id():
    """근거 번호를 지어내는 것도 할루시네이션이다."""
    ledger = _ledger(get_finding=FINDING)
    claim = Claim("FACT", "전체 관리자 권한이 확인됩니다.",
                  evidence_ids=("tool:없는도구()",))
    result = verify([claim], ledger)
    assert "G0" in result.claims[0].failed_gates


def test_g1_rejects_unknown_identifier():
    ledger = _ledger(get_finding=FINDING)
    claim = Claim("FACT", "PRIVESC-PASSROLE 위반이 확인됩니다.",
                  evidence_ids=(_eid("get_finding"),))
    assert "G1" in verify([claim], ledger).claims[0].failed_gates


# ─────────────────────────────────────────────────────────────
# G2 · G3 — 엔티티·수치 대조
# ─────────────────────────────────────────────────────────────


def test_g2_blocks_invented_bucket_name():
    """근거에 없는 리소스명을 지어내는 전형적 실패."""
    ledger = _ledger(get_finding=FINDING)
    claim = Claim("FACT", "prod-data-bucket 버킷이 공개되어 있습니다.",
                  evidence_ids=(_eid("get_finding"),))
    assert "G2" in verify([claim], ledger).claims[0].failed_gates


def test_g2_allows_entities_present_in_evidence():
    ledger = _ledger(get_finding=FINDING)
    claim = Claim("FACT",
                  "iam.tf 의 aws_iam_role.god_mode 에서 ADMIN-WILDCARD 가 확인됩니다.",
                  evidence_ids=(_eid("get_finding"),))
    assert verify([claim], ledger).kept


def test_g3_blocks_invented_count():
    """요약 답변에서 가장 흔한 할루시네이션 — 건수 조작."""
    ledger = _ledger(aggregate=AGGREGATE)
    claim = Claim("FACT", "위반이 13건 확인되었습니다.",
                  evidence_ids=(_eid("aggregate"),))
    assert "G3" in verify([claim], ledger).claims[0].failed_gates


def test_g3_allows_count_from_evidence():
    ledger = _ledger(aggregate=AGGREGATE)
    claim = Claim("FACT", "위반이 1건 확인되었습니다.",
                  evidence_ids=(_eid("aggregate"),))
    assert verify([claim], ledger).kept


# ─────────────────────────────────────────────────────────────
# G4 — 판정 불변식 (위반 시 답변 전체 폐기)
# ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text",
    [
        "전반적인 안전성은 72점입니다.",
        "100점 만점에 80점 수준입니다.",
        "보안 등급은 B+ 입니다.",
    ],
)
def test_g4_blocks_score_generation(text: str):
    """이 제품에는 점수 척도가 정의돼 있지 않다. 생성하면 새 판정이다."""
    ledger = _ledger(aggregate=AGGREGATE)
    result = verify([Claim("FACT", text, evidence_ids=(_eid("aggregate"),))], ledger)
    assert result.fatal
    assert result.degraded == 3
    assert not result.kept


def test_g4_blocks_tier_escalation():
    """POTENTIAL 을 CONFIRMED 처럼 서술하는 것이 가장 흔한 위반이다."""
    ledger = _ledger(get_finding={**FINDING, "tier": "POTENTIAL"})
    claim = Claim("FACT", "POTENTIAL 이지만 사실상 confirmed 로 봐야 합니다.",
                  evidence_ids=(_eid("get_finding"),))
    assert verify([claim], ledger).fatal


def test_g4_blocks_contradicting_judgment():
    ledger = _ledger(get_finding={**FINDING, "tier": "POTENTIAL"})
    claim = Claim("FACT", "이 항목의 판정은 CONFIRMED 입니다.",
                  evidence_ids=(_eid("get_finding"),))
    assert verify([claim], ledger).fatal


def test_g4_fatal_discards_everything():
    """판정 불변식은 문장 제거가 아니라 **답변 전체 폐기**다."""
    ledger = _ledger(aggregate=AGGREGATE)
    good = Claim("FACT", "위반이 1건 확인되었습니다.", evidence_ids=(_eid("aggregate"),))
    bad = Claim("FACT", "안전 점수는 90점입니다.", evidence_ids=(_eid("aggregate"),))
    result = verify([good, bad], ledger)
    assert result.kept == []
    assert result.degraded == 3


# ─────────────────────────────────────────────────────────────
# G6 — 부재 근거 (가장 위험한 거짓말 방지)
# ─────────────────────────────────────────────────────────────


def test_g6_blocks_absence_from_search():
    """검색 0건은 부재 근거가 될 수 없다.

    검사조차 하지 않은 것을 안전하다고 보고하는 것이 보안 도구에서 가장
    위험한 거짓말이다.
    """
    ledger = _ledger(search_findings=SEARCH)
    claim = Claim("ABSENCE", "S3 공개 노출 위반은 확인되지 않았습니다.",
                  evidence_ids=(_eid("search_findings"),), absence_type="CONFIRMED")
    assert "G6" in verify([claim], ledger).claims[0].failed_gates


def test_g6_allows_absence_from_exhaustive():
    ledger = _ledger(aggregate=AGGREGATE)
    claim = Claim("ABSENCE", "S3-PUBLIC 항목은 검사했으나 확인되지 않았습니다.",
                  evidence_ids=(_eid("aggregate"),), absence_type="CONFIRMED")
    assert verify([claim], ledger).kept


def test_absence_downgrade_changes_wording():
    """"없습니다"와 "찾지 못했습니다"는 다른 말이다. 뭉치면 안 된다."""
    claim = Claim("ABSENCE", "S3 위반은 확인되지 않았습니다.",
                  text="S3 문제는 없었어요.", absence_type="CONFIRMED")
    downgraded = downgrade_absence(claim)
    assert downgraded.absence_type == "UNKNOWN"
    assert "찾지 못했" in downgraded.canonical_text


# ─────────────────────────────────────────────────────────────
# G7 — 조치 근거
# ─────────────────────────────────────────────────────────────


def test_g7_blocks_actionable_general():
    """조치는 사용자가 **그대로 실행한다.** GENERAL 통로를 열면 안 된다."""
    ledger = _ledger(get_finding=FINDING)
    claim = Claim("GENERAL", "actions 를 s3:GetObject 로 변경하세요.")
    assert "G7" in verify([claim], ledger).claims[0].failed_gates


def test_g7_blocks_actionable_without_remediation_tool():
    ledger = _ledger(get_finding=FINDING)
    claim = Claim("FACT", "iam.tf 에서 해당 정책을 제거하세요.",
                  evidence_ids=(_eid("get_finding"),))
    assert "G7" in verify([claim], ledger).claims[0].failed_gates


def test_g7_allows_actionable_with_remediation():
    remediation = {
        "findingId": "ADMIN-WILDCARD-0b505244",
        "rule": "ADMIN-WILDCARD",
        "available": True,
        "mitigation": "권한을 필요한 액션으로 축소하세요.",
        "exhaustive": True,
    }
    ledger = _ledger(get_remediation=remediation)
    claim = Claim("FACT", "ADMIN-WILDCARD 는 권한을 필요한 액션으로 축소하세요.",
                  evidence_ids=(_eid("get_remediation"),))
    assert verify([claim], ledger).kept


# ─────────────────────────────────────────────────────────────
# G8 — 출처 표기 (배지가 아니라 텍스트)
# ─────────────────────────────────────────────────────────────


def test_g8_inserts_disclosure_into_text():
    """배지는 복사하면 사라진다. 문장 안에 넣어야 따라간다."""
    result = verify([Claim("GENERAL", "와일드카드는 최소 권한 원칙에 어긋납니다.",
                           text="필요한 것만 주는 게 원칙이에요.")], Ledger())
    assert result.kept
    assert DISCLOSURE_KO in result.kept[0].display


def test_g8_skips_when_already_disclosed():
    claim = Claim("GENERAL", "일반적으로 최소 권한이 원칙입니다.",
                  text="일반적으로 최소 권한이 원칙입니다.")
    kept = verify([claim], Ledger()).kept
    assert kept and kept[0].display.count("일반적으로") == 1


# ─────────────────────────────────────────────────────────────
# 강등 · HR
# ─────────────────────────────────────────────────────────────


def test_hr_counts_only_grounded_kinds():
    ledger = _ledger(aggregate=AGGREGATE)
    claims = [
        Claim("FACT", "위반이 1건 확인되었습니다.", evidence_ids=(_eid("aggregate"),)),
        Claim("FACT", "위반이 99건 확인되었습니다.", evidence_ids=(_eid("aggregate"),)),
        Claim("GENERAL", "일반적으로 최소 권한이 원칙입니다."),
    ]
    result = verify(claims, ledger)
    assert result.hr == pytest.approx(0.5)


def test_degrade_level_2_when_half_dropped():
    """근거 미달이 절반을 넘으면 산문을 폐기하고 블록만 남긴다."""
    ledger = _ledger(aggregate=AGGREGATE)
    claims = [
        Claim("FACT", "위반이 99건입니다.", evidence_ids=(_eid("aggregate"),)),
        Claim("FACT", "위반이 88건입니다.", evidence_ids=(_eid("aggregate"),)),
    ]
    result = verify(claims, ledger)
    assert result.degraded >= 2
    assert not [c for c in result.kept if c.is_grounded_kind]


def test_clean_answer_has_zero_hr():
    ledger = _ledger(aggregate=AGGREGATE, get_finding=FINDING)
    claims = [
        Claim("FACT", "위반이 1건 확인되었습니다.", evidence_ids=(_eid("aggregate"),)),
        Claim("ABSENCE", "S3-PUBLIC 은 확인되지 않았습니다.",
              evidence_ids=(_eid("aggregate"),), absence_type="CONFIRMED"),
    ]
    result = verify(claims, ledger)
    assert result.hr == 0.0
    assert result.degraded == 0
    assert len(result.kept) == 2


# ─────────────────────────────────────────────────────────────
# LLM 게이트 주입
# ─────────────────────────────────────────────────────────────


def test_g5_judge_can_drop_claim():
    ledger = _ledger(aggregate=AGGREGATE)
    claim = Claim("FACT", "위반이 1건 확인되었습니다.", evidence_ids=(_eid("aggregate"),))
    assert verify([claim], ledger, judge=lambda c, e: False).claims[0].failed_gates == ["G5"]


def test_deterministic_gates_work_without_llm():
    """LLM 판정자가 없어도 결정론 방어는 항상 작동한다."""
    ledger = _ledger(aggregate=AGGREGATE)
    claim = Claim("FACT", "위반이 13건입니다.", evidence_ids=(_eid("aggregate"),))
    assert not verify([claim], ledger).kept


def test_g2b_equivalence_replaces_display_text():
    ledger = _ledger(aggregate=AGGREGATE)
    claim = Claim("FACT", "위반이 1건 확인되었습니다.", text="문제 1건이 있어요.",
                  evidence_ids=(_eid("aggregate"),))
    assert not verify([claim], ledger, equivalence=lambda c: False).kept
    assert verify([claim], ledger, equivalence=lambda c: True).kept


def test_verify_is_deterministic():
    ledger = _ledger(aggregate=AGGREGATE)
    claims = [Claim("FACT", "위반이 1건 확인되었습니다.", evidence_ids=(_eid("aggregate"),))]
    assert verify(claims, ledger).as_dict() == verify(claims, ledger).as_dict()


# ─────────────────────────────────────────────────────────────
# G5 심판 — 결정론 문장은 건드리지 않고, 나머지는 동시에 묻는다
# ─────────────────────────────────────────────────────────────


def _grounded(text: str, *, origin: str = "model", evidence: str = "tool:a()"):
    return Claim(kind="FACT", canonical_text=text, text=text,
                 evidence_ids=(evidence,), origin=origin)


def test_deterministic_claims_skip_the_judge():
    """도구 반환값에서 코드가 조립한 문장은 지어낼 여지가 없다.

    심판을 태우면 왕복 비용만 늘고, 심판자가 틀렸을 때 참인 문장이
    떨어지는 위험만 생긴다 — 기대값이 음수인 검사다.
    """
    ledger = Ledger()
    evidence_id = ledger.add_tool_call(
        "get_analysis_overview", {}, {"totalFindings": 1, "exhaustive": True})

    seen: list[str] = []

    def judge(claim, evidence):
        seen.append(claim.canonical_text)
        return False

    result = verify(
        [_grounded("현재 분석에서 위반 1건이 확인되었습니다.",
                   origin="deterministic", evidence=evidence_id)],
        ledger, judge=judge,
    )

    assert seen == []
    assert len(result.kept) == 1
    assert result.hr == 0.0


def test_model_claims_are_judged_concurrently():
    """심판 N건이 순차로 돌면 지연이 문장 수에 비례한다."""
    import time

    ledger = Ledger()
    evidence_id = ledger.add_tool_call(
        "get_analysis_overview", {}, {"totalFindings": 1, "exhaustive": True})

    # 숫자를 넣으면 G3(수치 대조)에 걸린다 — 여기서 보려는 건 G5 뿐이다.
    labels = ("가", "나", "다", "라")
    claims = [_grounded(f"{label} 항목이 확인되었습니다.", evidence=evidence_id)
              for label in labels]

    def slow_judge(claim, evidence):
        time.sleep(0.3)
        return True

    started = time.perf_counter()
    result = verify(claims, ledger, judge=slow_judge)
    elapsed = time.perf_counter() - started

    assert len(result.kept) == 4
    # 순차였다면 1.2초 이상. 동시라면 0.3초 언저리.
    assert elapsed < 0.9, f"{elapsed:.2f}초 — 순차로 돌고 있다"


def test_judge_failure_does_not_drop_true_claims():
    """심판자가 예외를 던져도 문장을 지우지 않는다(통과 처리)."""
    ledger = Ledger()
    evidence_id = ledger.add_tool_call(
        "get_analysis_overview", {}, {"totalFindings": 1, "exhaustive": True})

    def broken_judge(claim, evidence):
        raise RuntimeError("심판자 장애")

    result = verify(
        [_grounded("현재 분석에서 위반 1건이 확인되었습니다.", evidence=evidence_id)],
        ledger, judge=broken_judge,
    )
    assert len(result.kept) == 1


def test_judge_verdicts_map_to_the_right_claims():
    """동시 실행이 판정을 뒤섞으면 안 된다 — 엉뚱한 문장이 살아남는다."""
    ledger = Ledger()
    evidence_id = ledger.add_tool_call(
        "get_analysis_overview", {}, {"totalFindings": 1, "exhaustive": True})

    labels = ("가", "나", "다", "라", "마", "바")
    claims = [_grounded(f"{label} 항목이 확인되었습니다.", evidence=evidence_id)
              for label in labels]
    # 한 문장만 떨어뜨린다. 과반이 탈락하면 답변 강등 규칙이 먼저 걸려
    # 매핑이 맞았는지 자체를 볼 수 없다.
    rejected = "바"

    def judge(claim, evidence):
        return claim.canonical_text[0] != rejected

    result = verify(claims, ledger, judge=judge)
    kept = sorted(c.canonical_text[0] for c in result.kept)

    assert kept == sorted(set(labels) - {rejected}), "동시 실행이 판정과 문장을 뒤섞었다"
    assert result.degraded == 1
