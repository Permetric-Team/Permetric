"""ISMS-P 매퍼 검증 — 결정론·상태모델·특수처리·스코프 정합성.

매퍼는 엔진 report(dict)를 입력받는 독립 계층이므로,
엔진이 생성해둔 reports/*.json을 픽스처로 사용한다.

실행: python -m pytest analyzer/tests/test_ismsp.py -q
"""
from __future__ import annotations

import json
import os

from analyzer.ismsp import build_isms_p_report, load_mapping

REPORTS = os.path.join(os.path.dirname(__file__), "..", "..", "reports")
_META = {"analyzedAt": "2026-01-01T00:00:00Z", "targetRepo": "x", "commitHash": "x"}


def _report(name: str) -> dict:
    with open(os.path.join(REPORTS, f"{name}.json"), encoding="utf-8") as f:
        return json.load(f)


def _build(name: str, usage=None) -> dict:
    return build_isms_p_report(_report(name), dict(_META), usage_manifest=usage)


def _by_id(out: dict) -> dict:
    return {c["controlId"]: c for c in out["controls"]}


# ── 구조·수량 ────────────────────────────────────────────
def test_always_101_controls():
    out = _build("repo9-s3-exposure")
    assert len(out["controls"]) == 101


def test_coverage_level_distribution():
    """정적 매핑: 어떤 report든 coverageLevel 분포 불변."""
    for name in ("repo2-clean", "repo9-s3-exposure", "repo7-overperm"):
        out = _by_id(_build(name))
        dist = {}
        for c in out.values():
            dist[c["coverageLevel"]] = dist.get(c["coverageLevel"], 0) + 1
        assert dist == {"FULL": 3, "PARTIAL": 4, "REFERENCE_ONLY": 7, "NONE": 87}


def test_single_schema_all_controls_same_keys():
    out = _build("repo9-s3-exposure")
    keysets = {frozenset(c.keys()) for c in out["controls"]}
    assert len(keysets) == 1, "모든 항목이 동일 키 집합이어야(단일 스키마)"


def test_explanation_fields_null_from_engine():
    """엔진은 explanationKo·explanationSource를 항상 null로 생성(RAG/템플릿이 채움)."""
    for name in ("repo2-clean", "repo9-s3-exposure", "repo7-overperm"):
        for result in _build(name)["controls"]:
            assert result["explanationKo"] is None
            assert result["explanationSource"] is None


def test_explanation_fields_present_in_every_control():
    """단일 스키마: 101개 전부가 두 키를 가져야(계약 required)."""
    out = _build("repo9-s3-exposure")
    for result in out["controls"]:
        assert "explanationKo" in result
        assert "explanationSource" in result


def test_autoscope_null_for_none_and_reference_only():
    """계약: autoScope는 FULL/PARTIAL만 non-null, 그 외(NONE·REFERENCE_ONLY)는 null."""
    for name in ("repo2-clean", "repo9-s3-exposure", "repo7-overperm"):
        for result in _build(name)["controls"]:
            if result["coverageLevel"] in ("NONE", "REFERENCE_ONLY"):
                assert result["autoScope"] is None, result["controlId"]
            else:  # FULL, PARTIAL
                assert result["autoScope"] is not None, result["controlId"]


def test_controls_sorted_by_id():
    out = _build("repo2-clean")
    ids = [c["controlId"] for c in out["controls"]]
    keyed = sorted(ids, key=lambda x: [int(p) for p in x.split(".")])
    assert ids == keyed


# ── 결정론 ───────────────────────────────────────────────
def test_determinism():
    a = _build("repo9-s3-exposure")
    b = _build("repo9-s3-exposure")
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


# ── 상태 모델: FULL만 SATISFIED ──────────────────────────
def test_only_full_can_be_satisfied():
    for name in ("repo2-clean", "repo9-s3-exposure", "repo7-overperm"):
        for c in _build(name)["controls"]:
            if c["status"] == "SATISFIED":
                assert c["coverageLevel"] == "FULL"


def test_clean_repo_full_satisfied():
    """정상 레포: FULL 항목(위반 없음)은 SATISFIED."""
    out = _by_id(_build("repo2-clean"))
    assert out["2.5.5"]["status"] == "SATISFIED"
    assert out["2.5.5"]["relatedRiskDetected"] is False


def test_partial_never_satisfied_even_when_clean():
    """PARTIAL은 위반 없어도 항목 전체 SATISFIED 금지."""
    out = _by_id(_build("repo2-clean"))
    assert out["2.10.3"]["coverageLevel"] == "PARTIAL"
    assert out["2.10.3"]["status"] == "INSUFFICIENT_EVIDENCE"


def test_violation_makes_needs_review():
    """S3 노출 → 2.10.3(PARTIAL) NEEDS_REVIEW."""
    out = _by_id(_build("repo9-s3-exposure"))
    assert out["2.10.3"]["status"] == "NEEDS_REVIEW"
    assert out["2.10.3"]["relatedRiskDetected"] is True


def test_satisfied_has_no_remediation():
    """SATISFIED(기준 충족) 항목에는 remediationKo가 노출되면 안 된다.

    YAML의 remediationKo는 항목 단위 정적 문구(위반 여부와 무관하게 존재)이므로,
    런타임 status가 SATISFIED인 경우 map_control()에서 None으로 게이팅해야 한다.
    2.5.5는 YAML에 remediationKo가 정의돼 있고 repo2-clean에서는 SATISFIED가
    되는 항목이라 회귀 확인에 적합하다.
    """
    out = _by_id(_build("repo2-clean"))
    assert out["2.5.5"]["status"] == "SATISFIED"
    assert out["2.5.5"]["remediationKo"] is None


def test_non_satisfied_keeps_remediation():
    """SATISFIED가 아닌 항목은 기존처럼 remediationKo를 그대로 유지한다."""
    out = _by_id(_build("repo9-s3-exposure"))
    assert out["2.5.5"]["status"] != "SATISFIED"
    assert out["2.5.5"]["remediationKo"]


def test_reference_only_uses_flag_not_status():
    """REFERENCE_ONLY: status는 INSUFFICIENT_EVIDENCE 고정, 위험은 플래그로."""
    out = _by_id(_build("repo9-s3-exposure"))
    for cid in ("2.6.7", "3.3.1"):
        assert out[cid]["status"] == "INSUFFICIENT_EVIDENCE"
        assert out[cid]["relatedRiskDetected"] is True


# ── 입력 누락(fail-closed) ───────────────────────────────
def test_usage_missing_fail_closed():
    """usage 없으면 2.5.6(FULL)·2.11.3(REF)이 MISSING 처리."""
    out = _by_id(_build("repo9-s3-exposure", usage=None))
    c56 = out["2.5.6"]
    assert c56["status"] == "INSUFFICIENT_EVIDENCE"
    assert c56["relatedRiskDetected"] is None
    assert c56["inputAssessment"]["state"] == "MISSING"
    assert c56["inputAssessment"]["missingInputs"] == ["CloudTrail", "Access Advisor"]
    assert c56["coverageLevel"] == "FULL"  # 강등 아님
    assert c56["autoScope"]["resultKo"] == "입력 부족으로 미실행"


def test_usage_present_enables_judgment():
    """usage 있고 위험 있으면 2.5.6 NEEDS_REVIEW, autoScope도 위반 표기."""
    risky = [{"principal": "r", "service": "iam", "state": "UNUSED",
              "removalPriority": "CRITICAL_REMOVE"}]
    out = _by_id(_build("repo2-clean", usage=risky))
    c = out["2.5.6"]
    assert c["status"] == "NEEDS_REVIEW"
    assert c["inputAssessment"]["state"] == "AVAILABLE"
    assert "탐지" in c["autoScope"]["resultKo"]


def test_usage_present_clean_satisfied():
    """usage 있고 위험 없으면 2.5.6 SATISFIED."""
    clean = [{"principal": "r", "service": "s3", "state": "USED", "removalPriority": "KEEP"}]
    out = _by_id(_build("repo2-clean", usage=clean))
    assert out["2.5.6"]["status"] == "SATISFIED"


# ── riskCount: D27-USAGE 건수 단일 소스(회귀 방지) ────────
def test_risk_count_matches_autoscope_and_reason_for_2_5_6():
    """2.5.6: D27-USAGE 위험 1건 → riskCount·autoScope.resultKo·judgmentReasonKo가
    모두 같은 정확한 건수(1)를 가리켜야 한다(과거 버그: 각각 1건/1건 이상/0건으로 불일치)."""
    risky = [{"principal": "r", "service": "iam", "state": "UNUSED",
              "removalPriority": "CRITICAL_REMOVE"}]
    out = _by_id(_build("repo2-clean", usage=risky))
    c = out["2.5.6"]
    assert c["riskCount"] == 1
    assert c["autoScope"]["resultKo"] == "위반 1건 탐지"
    assert c["judgmentReasonKo"] == "detector가 위반 1건 탐지."
    assert "1건 이상" not in c["judgmentReasonKo"]


def test_risk_count_present_for_2_11_3_reference_only():
    """2.11.3(REFERENCE_ONLY): autoScope는 여전히 null이지만 riskCount는
    정확한 건수를 노출해야 한다(과거 버그: RAG가 findings 기준으로 0건 계산)."""
    risky = [{"principal": "r", "service": "iam", "state": "UNUSED",
              "removalPriority": "CRITICAL_REMOVE"}]
    out = _by_id(_build("repo2-clean", usage=risky))
    c = out["2.11.3"]
    assert c["coverageLevel"] == "REFERENCE_ONLY"
    assert c["autoScope"] is None  # 계약 유지: REFERENCE_ONLY는 autoScope null
    assert c["riskCount"] == 1


def test_risk_count_null_for_non_d27_controls():
    """D27-USAGE를 쓰지 않는 일반 detector 통제는 riskCount가 null이어야
    한다(기존 findings.length 기반 동작 유지, 회귀 없음)."""
    out = _by_id(_build("repo9-s3-exposure"))
    c = out["2.10.3"]  # S3-PUBLIC/TRUST-PUBLIC 기반, D27-USAGE 아님
    assert c["riskCount"] is None
    assert c["status"] == "NEEDS_REVIEW"
    assert "3건" in c["judgmentReasonKo"]  # 기존 로직대로 PRIMARY findings 건수 사용


def test_risk_count_null_when_usage_missing():
    """usage 입력 자체가 없어 MISSING인 2.5.6은 riskCount도 null이어야 한다."""
    out = _by_id(_build("repo9-s3-exposure", usage=None))
    assert out["2.5.6"]["riskCount"] is None


def test_rag_explanation_uses_risk_count_not_findings_length():
    """RAG explanationKo가 findings 길이가 아니라 riskCount를 사용해 정확한
    건수를 출력해야 한다(과거 버그: '위반 0건이 확인되어'로 잘못 생성됨)."""
    from analyzer.ismsp.rag import generate_explanations

    risky = [{"principal": "r", "service": "iam", "state": "UNUSED",
              "removalPriority": "CRITICAL_REMOVE"}]
    out = _build("repo2-clean", usage=risky)
    c56 = next(c for c in out["controls"] if c["controlId"] == "2.5.6")
    assert c56["findings"] == []  # D27-USAGE는 findings에 안 들어감(구조 불변)
    results = {r["controlId"]: r for r in generate_explanations([c56])}
    text = results["2.5.6"]["explanationKo"]
    assert "위반 1건" in text
    assert "위반 0건" not in text


# ── 특수 처리 ────────────────────────────────────────────
def test_all_findings_special(  ):
    """2.11.2 ALL-FINDINGS: 전체 finding을 REFERENCE role로 수집."""
    out = _by_id(_build("repo9-s3-exposure"))
    c = out["2.11.2"]
    assert c["coverageLevel"] == "REFERENCE_ONLY"
    if c["findings"]:
        assert all(f["role"] == "REFERENCE" for f in c["findings"])


def test_none_control_shape():
    """NONE 항목: state=NOT_APPLICABLE, rrd=null, findings 비어있음."""
    out = _by_id(_build("repo2-clean"))
    c = out["1.1.1"]
    assert c["coverageLevel"] == "NONE"
    assert c["status"] == "INSUFFICIENT_EVIDENCE"
    assert c["relatedRiskDetected"] is None
    assert c["inputAssessment"]["state"] == "NOT_APPLICABLE"
    assert c["findings"] == []
    assert c["autoScope"] is None
    assert c["explanationKo"] is None
    assert c["explanationSource"] is None


# ── 매핑 데이터 정합성 ───────────────────────────────────
def test_mapping_role_rule():
    """YAML 역할 규칙: FULL/PARTIAL=PRIMARY, REFERENCE_ONLY=REFERENCE."""
    mapping = load_mapping()
    for c in mapping.values():
        expected = "REFERENCE" if c["coverageLevel"] == "REFERENCE_ONLY" else "PRIMARY"
        for r in c["rules"]:
            assert r["role"] == expected, f"{c['controlId']} {r['id']}"


def test_finding_evidence_inside():
    """evidence는 finding 내부에 있어야(항목 레벨 아님)."""
    out = _by_id(_build("repo9-s3-exposure"))
    c = out["2.10.3"]
    assert "evidence" not in c  # 항목 레벨엔 없음
    for f in c["findings"]:
        assert "evidence" in f and "standard" in f["evidence"]


def test_status_autoscope_consistency():
    """status와 autoScope.resultKo 모순 없음."""
    for name in ("repo2-clean", "repo9-s3-exposure", "repo7-overperm"):
        for c in _build(name)["controls"]:
            a = c.get("autoScope")
            if not a:
                continue
            if c["status"] == "NEEDS_REVIEW":
                assert a["resultKo"] != "위반 없음"
            if c["status"] == "SATISFIED":
                assert "탐지" not in a["resultKo"]
