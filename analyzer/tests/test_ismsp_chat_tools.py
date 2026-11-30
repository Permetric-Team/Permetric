"""도구 카탈로그·집계 테스트(ADR D-28 v5 §3, §4).

핵심 검증 대상은 `exhaustive` 규약이다. 이 플래그가 틀리면 **검사조차 하지 않은
것을 안전하다고 보고**하게 되므로, 보안 도구에서 가장 위험한 회귀다.
"""
from __future__ import annotations

import json
import os

import pytest

from analyzer.ismsp import chat_aggregate as agg
from analyzer.ismsp.chat_retrieve import build_retriever
from analyzer.ismsp.chat_tools import TOOLS, ToolContext, call, tool_specs

_REPORT = os.path.join(
    os.path.dirname(__file__), "..", "..", "reports", "repo10-iam-chain.json"
)


@pytest.fixture(scope="module")
def analysis() -> dict:
    with open(os.path.abspath(_REPORT), encoding="utf-8") as handle:
        return json.load(handle)


@pytest.fixture(scope="module")
def ctx(analysis: dict) -> ToolContext:
    return ToolContext(analysis, build_retriever(analysis))


# ─────────────────────────────────────────────────────────────
# exhaustive 규약 — 부재 증명의 토대
# ─────────────────────────────────────────────────────────────


EXHAUSTIVE_TRUE = (
    "get_analysis_overview",
    "get_finding",
    "aggregate",
    "get_remediation",
    "get_remediation_plan",
    "get_ismsp_result",
    "get_graph",
    "get_analyzed_scope",
    "list_capabilities",
)


def test_search_is_not_exhaustive(ctx: ToolContext):
    """top-k 검색은 부재 근거가 될 수 없다. 못 찾은 것과 없는 것은 다르다."""
    assert call(ctx, "search_findings", {"query": "s3"})["exhaustive"] is False


def test_top_findings_exhaustive_follows_truncation(ctx: ToolContext):
    """`top_findings` 는 잘렸는지에 따라 전수 여부가 달라진다.

    이 도구는 정렬된 상위 N 을 준다. N 에서 잘렸는데 전수라고 말하면
    "그 외에는 위반이 없습니다" 가 G6 를 통과한다 — **보지도 않은 항목을
    안전하다고 보고**하게 된다. 반대로 전체가 N 안에 들어왔다면 실제 전수다.
    """
    truncated = call(ctx, "top_findings", {"limit": 1})
    assert truncated["truncated"] is True
    assert truncated["exhaustive"] is False

    whole = call(ctx, "top_findings", {"limit": 10_000})
    assert whole["truncated"] is False
    assert whole["exhaustive"] is True


@pytest.mark.parametrize("dimension", list(agg.DIMENSIONS))
def test_aggregate_is_exhaustive(ctx: ToolContext, dimension: str):
    assert call(ctx, "aggregate", {"dimension": dimension})["exhaustive"] is True


def test_absence_confirmed_flow(ctx: ToolContext):
    """"S3 위반 없습니다"를 말할 수 있는 유일한 경로.

    universe에 있는데 counts에 없다 → 검사했고 발견되지 않음(ABSENCE_CONFIRMED).
    """
    result = call(ctx, "aggregate", {"dimension": "rule"})
    assert result["exhaustive"] is True
    assert result["universeKnown"] is True
    assert "S3-PUBLIC" in result["universe"]
    assert "S3-PUBLIC" not in result["counts"]
    assert "S3-PUBLIC" in result["notFound"]


def test_universe_unknown_blocks_absence(ctx: ToolContext):
    """principal·file은 사전 정의된 전체 집합이 없다.

    `universeKnown: False`면 "그런 주체는 없습니다"라고 말할 수 없다 —
    이 레포에 없다는 것과 존재할 수 없다는 것은 다르기 때문이다.
    """
    assert call(ctx, "aggregate", {"dimension": "principal"})["universeKnown"] is False
    assert call(ctx, "aggregate", {"dimension": "rule"})["universeKnown"] is True


def test_rule_universe_matches_static_kb():
    """규칙 전체 집합은 정적 KB가 단일 원천이다. 어긋나면 부재 판정이 틀린다."""
    assert set(agg.rule_universe()) == set(agg.RULE_KB.keys())
    assert len(agg.rule_universe()) >= 8


# ─────────────────────────────────────────────────────────────
# 판정 불변식
# ─────────────────────────────────────────────────────────────


def test_plan_sort_is_deterministic(ctx: ToolContext):
    """우선순위를 LLM이 매기면 새 판정이 된다. 코드가 고정 키로 계산한다."""
    first = call(ctx, "get_remediation_plan", {})
    second = call(ctx, "get_remediation_plan", {})
    assert [s["findingId"] for s in first["steps"]] == [
        s["findingId"] for s in second["steps"]
    ]
    assert first["sortKeys"] == list(agg.PLAN_SORT_KEYS)


def test_plan_orders_critical_confirmed_first(ctx: ToolContext):
    steps = call(ctx, "get_remediation_plan", {})["steps"]
    assert steps[0]["severity"] == "critical"
    assert steps[0]["tier"] == "CONFIRMED"
    ranks = [
        (agg.SEVERITY_UNIVERSE.index(s["severity"]), 0 if s["tier"] == "CONFIRMED" else 1)
        for s in steps
    ]
    assert ranks == sorted(ranks)


def test_plan_reports_missing_remediation(ctx: ToolContext):
    """조치 방법이 없는 항목을 숨기면 계획이 완전한 것처럼 오해된다."""
    plan = call(ctx, "get_remediation_plan", {})
    assert plan["withRemediation"] + plan["withoutRemediation"] == plan["totalSteps"]


def test_aggregate_does_not_invent_severity(ctx: ToolContext):
    """집계는 판정을 읽기만 한다. 없는 severity를 만들지 않는다."""
    counts = call(ctx, "aggregate", {"dimension": "severity"})["counts"]
    assert set(counts) <= set(agg.SEVERITY_UNIVERSE)


# ─────────────────────────────────────────────────────────────
# 정직성 — 커버리지를 숨기지 않는가
# ─────────────────────────────────────────────────────────────


def test_ismsp_coverage_is_disclosed(ctx: ToolContext):
    """"ISMS-P 14개 검사했다"는 과장이다.

    자동 판정되는 것은 coverageLevel=FULL 항목뿐이고, REFERENCE_ONLY는
    참고 신호일 뿐 판정 대상이 아니다(analyzer/ismsp/rag.py D-5·D-6).
    """
    coverage = call(ctx, "search_ismsp", {})["kbCoverage"]
    assert coverage["total101"] == 101
    assert coverage["defined"] < coverage["total101"]
    assert coverage["autoJudgedOnly"] <= coverage["defined"]
    assert coverage["byCoverageLevel"].get("REFERENCE_ONLY", 0) > 0


def test_unmapped_control_gets_honest_answer(ctx: ToolContext):
    """매핑 안 된 통제는 '모른다'가 아니라 '이름은 알고 판정은 안 한다'."""
    result = call(ctx, "search_ismsp", {"controlId": "2.9.4"})
    assert result["mapped"] is False
    assert result["items"] and result["items"][0]["controlNameKo"]
    assert "자동 점검" in result["reasonKo"]


def test_scope_lists_what_was_not_analyzed(ctx: ToolContext):
    """"안 본 영역"을 근거 있게 말하기 위한 도구."""
    scope = call(ctx, "get_analyzed_scope", {})
    assert scope["notAnalyzed"]["areas"]
    assert scope["ismspCoverage"]["automated"] < scope["ismspCoverage"]["total"]


def test_capabilities_offer_alternatives(ctx: ToolContext):
    """`cannotAnswer`는 거절 목록이 아니라 대안 트리거다(ADR §5.4)."""
    caps = call(ctx, "list_capabilities", {})
    assert caps["cannotAnswer"]
    for entry in caps["cannotAnswer"]:
        assert entry["reasonKo"] and entry["insteadKo"]
        assert entry["insteadTools"]
        for tool_name in entry["insteadTools"]:
            # get_fix_guidance 는 다음 단계(P4)에서 추가된다.
            assert tool_name in TOOLS or tool_name == "get_fix_guidance"


def test_remediation_marks_template_placeholder(ctx: ToolContext):
    """STATIC 분석에서는 템플릿의 액션 목록을 확정할 수 없다(ADR §4.2)."""
    plan = call(ctx, "get_remediation_plan", {})
    target = next(s for s in plan["steps"] if s["rule"] == "ADMIN-WILDCARD")
    result = call(ctx, "get_remediation", {"findingId": target["findingId"]})
    assert result["available"] is True
    if result["templateHasPlaceholder"]:
        assert result["caveats"]


# ─────────────────────────────────────────────────────────────
# 견고성 — 예외를 던지지 않는가
# ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name, args, code",
    [
        ("없는도구", {}, "UNKNOWN_TOOL"),
        ("get_finding", {}, "MISSING_ARGUMENT"),
        ("get_finding", {"findingId": "T-999"}, "FINDING_NOT_FOUND"),
        ("aggregate", {"dimension": "존재하지않음"}, "UNKNOWN_DIMENSION"),
        ("search_findings", {"query": "   "}, "EMPTY_QUERY"),
    ],
)
def test_errors_are_structured_not_raised(ctx: ToolContext, name, args, code):
    """예외를 던지면 에이전트가 재시도할 수 없어 응답 사다리가 끊긴다."""
    result = call(ctx, name, args)
    assert result["error"] == code


def test_unknown_args_are_dropped(ctx: ToolContext):
    result = call(ctx, "get_analysis_overview", {"없는인자": 1})
    assert result.get("ignoredArgs") == ["없는인자"]
    assert result["totalFindings"] >= 0


def test_overview_always_returns_something():
    """응답 사다리 L6가 실패할 수 없는 근거."""
    empty = ToolContext({}, build_retriever(None))
    result = call(empty, "get_analysis_overview", {})
    assert result["exhaustive"] is True
    assert result["totalFindings"] == 0
    assert result["ruleUniverse"]


def test_graph_unavailable_is_structured():
    empty = ToolContext({}, build_retriever(None))
    assert call(empty, "get_graph", {})["error"] == "GRAPH_UNAVAILABLE"


@pytest.mark.parametrize("name", EXHAUSTIVE_TRUE)
def test_every_tool_declares_exhaustive(ctx: ToolContext, name: str):
    """플래그 누락은 조용한 실패를 만든다. 전 도구에서 강제한다."""
    args = {"dimension": "rule"} if name == "aggregate" else {}
    if name in ("get_finding", "get_remediation"):
        plan = call(ctx, "get_remediation_plan", {})
        args = {"findingId": plan["steps"][0]["findingId"]}
    assert call(ctx, name, args)["exhaustive"] is True


def test_tool_specs_are_complete():
    specs = tool_specs()
    assert len(specs) == len(TOOLS)
    for spec in specs:
        assert spec["description"], f"{spec['name']} 설명 누락"
        assert spec["parameters"]["type"] == "object"
