"""ISMS-P usage 증적 처리 회귀 — 증적이 없는데 충족(SATISFIED)으로 판정되지 않게 한다.

무엇이 잘못됐었나:
  엔진은 usage가 없어도(STATIC), 또는 usage가 있어도 분석 대상과 매칭되는 주체가 없어도
  `unused_permissions = []`를 내보낸다. API가 이것을 매퍼의 `usage_manifest` 인자로 그대로 넘기면
  매퍼는 `[]`를 "usage를 분석했고 위험 0건"으로 읽어 2.5.6(접근권한 검토)을 SATISFIED로 판정한다.
  매퍼의 fail-closed(입력 부족) 분기는 `None`일 때만 동작한다.

API(`apps/api/src/analyses/usage-evidence.ts`)가 매퍼에 넘기는 값의 계약:
  사용 기록 미제공          → None
  사용 기록 있음·미매칭      → None
  유효 기록·위험 신호 없음   → 항목 리스트(위험 항목 0건)
  유효 기록·미사용/과다 위험 → 항목 리스트(위험 항목 N건)

미제공과 미매칭은 둘 다 매퍼 입력이 None 이지만 판정 사유가 다르다. API 가 헬퍼 상태를
`usage_state`로 함께 넘기면(UNMATCHED 만 의미 있음) 매퍼가 누락 입력 표기만 바꾸고, 사유·설명·
화면·내보내기·AI 도우미는 모두 inputAssessment.missingInputs 를 그대로 쓰므로 한 곳에서
구분된다. 판정(status)은 불변.

이 테스트는 엔진을 수정하지 않고 위 계약을 고정한다. node(>=22.6)가 있으면 실제 TS 헬퍼를
실행해 이 계약과 일치하는지도 교차 검증하고, 없으면 그 부분만 건너뛴다.

실행: python -m pytest analyzer/tests/test_ismsp_usage_evidence.py -q
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import unittest

from analyzer.evidence.usage import compute_unused, usage_manifest
from analyzer.ismsp import apply_explanations, build_isms_p_report, mapper

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
REPORTS = os.path.join(ROOT, "reports")
RESOLVER_TS = os.path.join(ROOT, "apps", "api", "src", "analyses", "usage-evidence.ts")
_META = {"analyzedAt": "2026-01-01T00:00:00Z", "targetRepo": "x", "commitHash": "x"}
_MISSING = ["CloudTrail", "Access Advisor"]
_UNMATCHED = ["분석 대상과 매칭되는 사용 기록"]
_STATE = {
    "S1_미제공": "NOT_PROVIDED",
    "S2_미매칭": "UNMATCHED",
    "S3_유효_위험없음": "NO_RISK",
    "S4_유효_위험있음": "RISK_FOUND",
}


# ── 픽스처: 엔진의 실제 함수로 report 의 usage 두 필드를 만든다 ─────────────
def _load(name: str) -> dict:
    with open(os.path.join(REPORTS, f"{name}.json"), encoding="utf-8") as f:
        return json.load(f)


def _usage(principals: dict) -> dict:
    return {
        "asOf": "2026-11-01T00:00:00Z",
        "source": "CLOUDTRAIL",
        "signalType": "FREQUENCY",
        "window": {"days": 90},
        "principals": principals,
    }


def _used(n: int = 120) -> dict:
    return {"state": "USED", "count": n, "lastUsed": "2026-10-30T00:00:00Z"}


def _engine_report(base: str, usage: dict | None) -> dict:
    """report.py `to_dict`와 같은 호출로 unused_permissions / usage_manifest 산출."""
    rep = dict(_load(base))
    rep["unused_permissions"] = compute_unused(rep["inventory"], usage, rep["findings"])
    rep["usage_manifest"] = usage_manifest(rep["inventory"], usage)
    return rep


def _s1_not_provided() -> dict:
    return _engine_report("repo2-clean", None)  # STATIC: usage 없음


def _s2_unmatched() -> dict:
    # usage 는 제출됐지만 어떤 주체도 분석 대상(app-role)과 맞지 않는다.
    return _engine_report("repo2-clean", _usage({"unrelated-role": {"services": {"s3": _used()}}}))


def _s3_valid_no_risk() -> dict:
    # app-role 이 부여받은 서비스(dynamodb, s3)를 모두 실제 사용 + CONFIRMED 위험 없음.
    return _engine_report(
        "repo2-clean",
        _usage({"app-role": {"services": {"dynamodb": _used(), "s3": _used()}}}),
    )


def _s4_valid_risk() -> dict:
    # data-pipeline 만 매칭(일부 매칭): s3 만 사용 → 나머지 서비스는 미사용,
    # s3 는 CONFIRMED 위험과 결합.
    return _engine_report(
        "repo7-overperm",
        _usage({"data-pipeline": {"services": {"s3": _used()}}}),
    )


SCENARIOS = {
    "S1_미제공": _s1_not_provided,
    "S2_미매칭": _s2_unmatched,
    "S3_유효_위험없음": _s3_valid_no_risk,
    "S4_유효_위험있음": _s4_valid_risk,
}
_CACHE: dict[str, dict] = {}


def _scenario(key: str) -> dict:
    if key not in _CACHE:
        _CACHE[key] = SCENARIOS[key]()
    return _CACHE[key]


def _expected_mapper_input(rep: dict):
    """API 계약: 미제공·미매칭은 None, 유효 증적이면 unused_permissions 그대로."""
    man = rep.get("usage_manifest")
    if man is None or not man.get("matched"):
        return None
    return rep["unused_permissions"]


def _build(rep: dict, usage_input, usage_state: str | None = None):
    return build_isms_p_report(
        rep, dict(_META), usage_manifest=usage_input, usage_state=usage_state
    )


def _build_for(key: str) -> dict:
    """API 가 하는 대로: 계약상 매퍼 입력과 헬퍼 상태를 함께 넘긴다."""
    rep = _scenario(key)
    return _build(rep, _expected_mapper_input(rep), _STATE[key])


def _by_id(out: dict) -> dict:
    return {c["controlId"]: c for c in out["controls"]}


def _satisfied_ids(out: dict) -> set[str]:
    return {c["controlId"] for c in out["controls"] if c["status"] == "SATISFIED"}


# ── 0. 픽스처 자체가 이슈의 상황을 재현하는지(가짜 통과 방지) ──────────────
def test_fixtures_reproduce_the_four_situations():
    s1, s2, s3, s4 = (_scenario(k) for k in SCENARIOS)
    # 미제공: 엔진은 [] 와 None 을 내보낸다 — 이전 API 는 [] 를 그대로 넘겼다.
    assert s1["unused_permissions"] == [] and s1["usage_manifest"] is None
    # 미매칭: manifest 는 있으나 matched 가 비고, 항목은 [] — 마찬가지로 [] 가 넘어갔다.
    assert s2["unused_permissions"] == []
    assert s2["usage_manifest"]["matched"] == [] and s2["usage_manifest"]["unmatched"]
    # 유효·위험없음: 항목은 있으나 전부 KEEP.
    assert s3["usage_manifest"]["matched"] == ["aws_iam_role.app"]
    prios = {u["removalPriority"] for u in s3["unused_permissions"]}
    assert s3["unused_permissions"] and prios == {"KEEP"}
    # 유효·위험있음: 일부 매칭(unmatched 존재) + 위험 항목.
    assert s4["usage_manifest"]["matched"] and s4["usage_manifest"]["unmatched"]
    prios4 = {u["removalPriority"] for u in s4["unused_permissions"]}
    assert prios4 & {"CRITICAL_REMOVE", "REVIEW", "SCOPE_DOWN"}


# ── 1. 매퍼 계약(수정하지 않음): None → 입력 부족, [] → 유효 증적·위험 0건 ──
def test_mapper_contract_none_is_missing_and_empty_list_is_valid_evidence():
    rep = _scenario("S1_미제공")
    none_out = _by_id(_build(rep, None))["2.5.6"]
    assert none_out["status"] == "INSUFFICIENT_EVIDENCE"
    assert none_out["inputAssessment"] == {"state": "MISSING", "missingInputs": _MISSING}
    # 이것이 버그의 정체: [] 를 넘기면 증적이 없는데도 충족이 된다. API 는 [] 를 넘기면 안 된다.
    empty_out = _by_id(_build(rep, []))["2.5.6"]
    assert empty_out["status"] == "SATISFIED"
    assert empty_out["inputAssessment"]["state"] == "AVAILABLE"


# ── 2~5. 네 가지 조건별 ISMS-P 판정(2.5.6 / 2.11.3) ──────────────────────
def _assert_missing(out: dict, missing: list[str] = _MISSING):
    c = _by_id(out)
    for cid in ("2.5.6", "2.11.3"):
        assert c[cid]["status"] == "INSUFFICIENT_EVIDENCE", cid
        assert c[cid]["inputAssessment"] == {"state": "MISSING", "missingInputs": missing}, cid
    assert c["2.5.6"]["relatedRiskDetected"] is None
    assert c["2.5.6"]["riskCount"] is None
    assert c["2.5.6"]["autoScope"]["resultKo"] == "입력 부족으로 미실행"
    assert "fail-closed" in c["2.5.6"]["judgmentReasonKo"]
    assert "2.5.6" not in _satisfied_ids(out)


def test_not_provided_is_insufficient_evidence_not_satisfied():
    _assert_missing(_build_for("S1_미제공"))


def test_provided_but_unmatched_is_insufficient_evidence_not_satisfied():
    assert _expected_mapper_input(_scenario("S2_미매칭")) is None
    _assert_missing(_build_for("S2_미매칭"), _UNMATCHED)


def test_valid_usage_without_risk_is_satisfied():
    rep = _scenario("S3_유효_위험없음")
    out = _by_id(_build_for("S3_유효_위험없음"))
    assert out["2.5.6"]["status"] == "SATISFIED"
    assert out["2.5.6"]["inputAssessment"] == {"state": "AVAILABLE", "missingInputs": []}
    assert out["2.5.6"]["relatedRiskDetected"] is False
    assert out["2.5.6"]["riskCount"] == 0
    assert out["2.5.6"]["autoScope"]["resultKo"] == "위반 없음"
    assert out["2.5.6"]["remediationKo"] is None  # SATISFIED 에는 개선 권고 없음(기존 동작)
    # 2.11.3 은 REFERENCE_ONLY — 입력이 있어도 충족이 될 수 없다(기존 동작 유지).
    assert out["2.11.3"]["status"] == "INSUFFICIENT_EVIDENCE"
    assert out["2.11.3"]["inputAssessment"]["state"] == "AVAILABLE"
    assert out["2.11.3"]["relatedRiskDetected"] is False


def test_valid_usage_with_risk_needs_review():
    rep = _scenario("S4_유효_위험있음")
    out = _by_id(_build_for("S4_유효_위험있음"))
    risky = ("CRITICAL_REMOVE", "REVIEW", "SCOPE_DOWN")
    n = len([u for u in rep["unused_permissions"] if u["removalPriority"] in risky])
    assert n > 0
    assert out["2.5.6"]["status"] == "NEEDS_REVIEW"
    assert out["2.5.6"]["relatedRiskDetected"] is True
    assert out["2.5.6"]["riskCount"] == n
    assert out["2.5.6"]["inputAssessment"]["state"] == "AVAILABLE"
    assert out["2.11.3"]["status"] == "INSUFFICIENT_EVIDENCE"
    assert out["2.11.3"]["relatedRiskDetected"] is True
    assert out["2.11.3"]["inputAssessment"]["state"] == "AVAILABLE"


# ── 6. 종합 요약 집계 — 증적 없는 2.5.6 이 충족 수에 들어가지 않는다 ────────
def test_summary_counts_do_not_include_unevidenced_satisfied():
    o1, o2, o3 = (_build_for(k) for k in ("S1_미제공", "S2_미매칭", "S3_유효_위험없음"))
    for o in (o1, o2, o3):
        assert len(o["controls"]) == 101
        assert sum(1 for c in o["controls"] if c["status"] in
                   ("SATISFIED", "NEEDS_REVIEW", "INSUFFICIENT_EVIDENCE")) == 101
    # 같은 repo(repo2-clean)에서 usage 증적이 유효할 때만 2.5.6 하나가 더 충족으로 집계된다.
    assert _satisfied_ids(o3) - _satisfied_ids(o1) == {"2.5.6"}
    assert _satisfied_ids(o3) - _satisfied_ids(o2) == {"2.5.6"}
    assert _satisfied_ids(o1) == _satisfied_ids(o2)
    # 다른 FULL 항목(2.5.5, 2.6.3)은 usage 와 무관 — 판정이 변하지 않는다.
    for cid in ("2.5.5", "2.6.3"):
        assert _by_id(o1)[cid]["status"] == _by_id(o3)[cid]["status"] == "SATISFIED"


# ── 7. 설명(AI 도우미·보고서가 읽는 explanationKo) — 입력 부족은 템플릿 ─────
def test_missing_input_explanation_is_template_not_satisfied_wording():
    rep = _scenario("S1_미제공")
    out = apply_explanations(_build(rep, None), rag_fn=None)  # RAG(LLM) 미연결: 네트워크 불필요
    c = _by_id(out)["2.5.6"]
    assert c["explanationSource"] == "TEMPLATE"
    assert "CloudTrail" in c["explanationKo"] and "Access Advisor" in c["explanationKo"]
    assert c["status"] == "INSUFFICIENT_EVIDENCE"  # 설명 후처리는 판정을 바꾸지 않는다


# ── 7-b. 미제공 vs 미매칭 — 판정 사유만 구분한다 ─────────────────────────
def test_unmatched_reason_is_distinct_from_not_provided():
    o1, o2 = _build_for("S1_미제공"), _build_for("S2_미매칭")
    c1, c2 = _by_id(o1), _by_id(o2)
    for cid in ("2.5.6", "2.11.3"):
        assert c1[cid]["inputAssessment"]["missingInputs"] == _MISSING
        assert c2[cid]["inputAssessment"]["missingInputs"] == _UNMATCHED
        assert "CloudTrail" in c1[cid]["judgmentReasonKo"]
        assert "분석 대상과 매칭되는 사용 기록" in c2[cid]["judgmentReasonKo"]
        assert "CloudTrail" not in c2[cid]["judgmentReasonKo"]
        assert "fail-closed" in c2[cid]["judgmentReasonKo"]
        # 사유 외에는 모두 동일 — 판정·위험·자동 확인 범위는 바뀌지 않는다.
        drop = ("inputAssessment", "judgmentReasonKo")
        a = {k: v for k, v in c1[cid].items() if k not in drop}
        b = {k: v for k, v in c2[cid].items() if k not in drop}
        assert a == b, cid
    # 다른 통제는 어느 것도 영향받지 않는다.
    others = [cid for cid in c1 if cid not in ("2.5.6", "2.11.3")]
    assert all(c1[cid] == c2[cid] for cid in others)


def test_usage_state_is_optional_and_only_unmatched_changes_the_reason():
    rep = _scenario("S1_미제공")
    default = _by_id(_build(rep, None))
    assert default == _by_id(_build(rep, None, "NOT_PROVIDED"))  # 기존 호출·값 그대로
    assert default == _by_id(_build(rep, None, "UNKNOWN_STATE"))  # 모르는 값은 무시(기존 동작)
    # usage_manifest 가 있으면(유효 증적) 상태가 무엇이든 입력 부족으로 바뀌지 않는다.
    valid = _by_id(_build(rep, [], "UNMATCHED"))["2.5.6"]
    assert valid["status"] == "SATISFIED" and valid["inputAssessment"]["state"] == "AVAILABLE"


def test_unmatched_explanation_and_chat_reference_use_the_distinct_reason():
    out = apply_explanations(_build_for("S2_미매칭"), rag_fn=None)
    c = _by_id(out)["2.5.6"]
    assert c["explanationSource"] == "TEMPLATE"
    assert "분석 대상과 매칭되는 사용 기록" in c["explanationKo"]
    assert "CloudTrail" not in c["explanationKo"]
    # AI 도우미가 읽는 색인 문서(ismsp-result)도 같은 사유를 담는다.
    from analyzer.ismsp import chat_index

    doc = next(d for d in chat_index._ismsp_result_docs(out) if d.ref_id == "2.5.6")
    assert "분석 대상과 매칭되는 사용 기록" in doc.body
    assert doc.meta["status"] == "INSUFFICIENT_EVIDENCE"


def test_api_service_passes_the_helper_state_to_the_bridge():
    """서비스 배선 드리프트 방지(Nest 런타임 없이 소스로 확인)."""
    path = os.path.join(ROOT, "apps", "api", "src", "analyses", "analyses.service.ts")
    with open(path, encoding="utf-8") as f:
        src = f.read()
    assert "resolveUsageEvidence(report)" in src
    assert "usage_manifest: usage.mapperInput" in src
    assert "usage_state: usage.state" in src


# ── 8. 브리지 CLI(`python -m analyzer.ismsp`) — API 가 실제로 호출하는 경로 ─
def _run_bridge(
    report: dict, usage_input, usage_state: str | None = None
) -> tuple[int, dict | None, str]:
    # 서비스는 withExplanations=true 지만 RAG 는 LLM 호출이라 판정 검증에서는 끈다.
    payload = {"report": report, "metadata": dict(_META), "usage_manifest": usage_input,
               "usage_state": usage_state, "withExplanations": False}
    p = subprocess.run([sys.executable, "-m", "analyzer.ismsp"], cwd=ROOT,
                       input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                       capture_output=True, timeout=120)
    out = json.loads(p.stdout.decode("utf-8")) if p.returncode == 0 else None
    return p.returncode, out, p.stderr.decode("utf-8", "replace")


def test_bridge_succeeds_for_all_four_situations_without_error():
    for key in SCENARIOS:
        rep = _scenario(key)
        rc, out, err = _run_bridge(rep, _expected_mapper_input(rep), _STATE[key])
        assert rc == 0, f"{key}: {err[-300:]}"
        assert len(out["controls"]) == 101
    # 브리지 경유에서도 미제공/미매칭의 누락 입력이 구분된다.
    _, o1, _ = _run_bridge(_scenario("S1_미제공"), None, "NOT_PROVIDED")
    _, o2, _ = _run_bridge(_scenario("S2_미매칭"), None, "UNMATCHED")
    assert _by_id(o1)["2.5.6"]["inputAssessment"]["missingInputs"] == _MISSING
    assert _by_id(o2)["2.5.6"]["inputAssessment"]["missingInputs"] == _UNMATCHED


# ── 9. TS 헬퍼 교차 검증(node >= 22.6 필요, 없으면 건너뜀) ─────────────────
def _node_resolver(report) -> dict:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node 가 없어 TS 헬퍼 교차 검증을 건너뜀")
    ver = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip()
    m = re.match(r"v(\d+)\.(\d+)", ver)
    if not m or (int(m.group(1)), int(m.group(2))) < (22, 6):
        # TS 직접 실행(type stripping)은 22.6 부터. 그 미만 환경에서만 건너뛴다.
        raise unittest.SkipTest(f"node {ver}: TS 직접 실행 불가(>=22.6 필요)")
    script = (
        "import { pathToFileURL } from 'node:url';"
        "const m = await import(pathToFileURL(process.argv[1]).href);"
        "let s=''; for await (const c of process.stdin) s+=c;"
        "process.stdout.write(JSON.stringify(m.resolveUsageEvidence(JSON.parse(s))));"
    )
    p = subprocess.run([node, "--experimental-strip-types", "--no-warnings",
                        "--input-type=module", "-e", script, RESOLVER_TS],
                       input=json.dumps(report).encode("utf-8"), capture_output=True, timeout=60)
    # 실행 가능한 node 에서의 실패는 건너뛰지 않고 그대로 실패시킨다(진짜 회귀를 가리지 않도록).
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")[-400:]
    return json.loads(p.stdout.decode("utf-8"))


def test_ts_resolver_matches_contract_for_four_situations():
    for key, state in _STATE.items():
        rep = _scenario(key)
        got = _node_resolver(rep)
        assert got["state"] == state, key
        assert got["mapperInput"] == _expected_mapper_input(rep), key


def test_old_500_payload_shapes_now_reach_the_mapper_as_missing_not_crash():
    """예전 500: 매칭 요약 객체/문자열이 매퍼에 들어가 'str' object has no attribute 'get'."""
    base = _scenario("S3_유효_위험없음")
    shapes = [
        dict(base, unused_permissions=base["usage_manifest"]),          # 요약 객체가 항목 자리에
        dict(base, unused_permissions=["CLOUDTRAIL", "ACCESS_ADVISOR"]),  # 문자열 배열
        dict(base, unused_permissions=None),
    ]
    for rep in shapes:
        got = _node_resolver(rep)
        assert got["mapperInput"] is None
        rc, out, err = _run_bridge(rep, got["mapperInput"], got["state"])
        assert rc == 0, err[-300:]
        assert _by_id(out)["2.5.6"]["status"] == "INSUFFICIENT_EVIDENCE"


# ── 10. 드리프트 방지 — TS 헬퍼의 위험 집합이 매퍼와 같다 ───────────────────
def test_ts_risky_priorities_match_mapper():
    with open(RESOLVER_TS, encoding="utf-8") as f:
        src = f.read()
    m = re.search(r"RISKY_PRIORITIES[^=]*=\s*new Set\(\[(.*?)\]\)", src, re.S)
    assert m, "usage-evidence.ts 에서 RISKY_PRIORITIES 를 찾지 못함"
    ts_set = set(re.findall(r"'([A-Z_]+)'", m.group(1)))
    assert ts_set == set(mapper._USAGE_RISKY_PRIORITIES)
