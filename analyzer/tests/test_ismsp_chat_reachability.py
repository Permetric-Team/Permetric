"""도구 도달성 — 만든 도구는 **닿을 수 있어야 한다**.

왜 이 파일이 따로 있는가:

  도구를 만드는 것과 그 도구에 닿게 하는 것은 다른 일이다. 실제로
  `explain_view`(화면 읽는 법)와 `aggregate(ismsp_status)`(ISMS-P 판정 집계)는
  처음부터 있었지만 응답 사다리에 연결되지 않아 **한 번도 호출된 적이 없었다.**
  그 결과 "그래프 해석하는 방법" 이 ISMS-P 3.3.1 개인정보 제3자 제공으로,
  "isms-p 로 어떤 거 검증했어?" 가 ISMS-P 인증기준 개요로 답해졌다.
  둘 다 검색이 낱말만 보고 아무거나 집어온 것이다.

  단위 시험은 이런 실패를 잡지 못한다. 도구 자체는 완벽하게 동작하기
  때문이다. 끊긴 곳은 도구가 아니라 **도구로 가는 길**이었다.

이 시험의 설계 원칙:

  `TOOLS` 를 **순회한다.** 손으로 관리하는 목록과 대조하지 않는다.
  목록을 손으로 관리하면 새 도구가 추가될 때 목록에 넣는 것을 잊고,
  그러면 지금까지와 똑같이 조용히 뚫린다. 도구를 추가하는 사람은
  여기에 질문을 하나 등록해야만 시험을 통과할 수 있다.
"""
from __future__ import annotations

import json
import os

import pytest

from analyzer.ismsp.chat_agent import answer
from analyzer.ismsp.chat_retrieve import build_retriever
from analyzer.ismsp.chat_tools import TOOLS, ToolContext, call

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


@pytest.fixture(scope="module")
def finding_id(ctx: ToolContext) -> str:
    return call(ctx, "get_remediation_plan", {})["steps"][0]["findingId"]


@pytest.fixture(scope="module")
def runtime_ctx() -> ToolContext:
    """런타임 사용 이력이 있는 분석.

    `simulate_narrowing` 은 "무엇으로 줄일 것인가"를 관측 데이터에서 얻는다.
    STATIC 분석에는 그 재료가 없으므로 **부르지 않는 것이 옳다** — 줄일 대상을
    지어내면 그것이 곧 할루시네이션이다.
    """
    data = {
        "mode": "RUNTIME_ENHANCED",
        "findings": [
            {
                "id": "F-1",
                "rule": "ADMIN-WILDCARD",
                "title": "전체 관리자 권한",
                "severity": "critical",
                "tier": "CONFIRMED",
                "principal": "aws_iam_role.app",
                "source_file": "iam.tf",
                "source_line": 3,
                # 현재 정책이 허용하는 액션은 **최상위** `actions` 로 온다.
                "actions": ["s3:*"],
                "resources": ["*"],
            }
        ],
        "graph": {"nodes": [], "edges": []},
        # 관측 항목은 주체별 액션 단위이며 `state` 가 USED/UNUSED 를 가른다.
        "unusedPermissions": [
            {"principal": "aws_iam_role.app", "action": "s3:GetObject",
             "state": "USED", "grade": "USED", "service": "s3"},
            {"principal": "aws_iam_role.app", "action": "s3:DeleteObject",
             "state": "UNUSED", "grade": "UNUSED", "service": "s3",
             "removalPriority": "REMOVE"},
        ],
        "ismsp": {"controls": []},
    }
    return ToolContext(data, build_retriever(data))


# ─────────────────────────────────────────────────────────────
# 도구별 도달 질문
#
# 새 도구를 추가하면 여기에도 질문을 하나 등록해야 한다. 등록하지 않으면
# 아래 `test_every_tool_has_a_question` 이 먼저 실패한다.
# ─────────────────────────────────────────────────────────────

#: 도구 → 그 도구가 답이 되는 질문. `{fid}` 는 실제 finding ID 로 치환된다.
REACHING_QUESTIONS: dict[str, str] = {
    # 근거 수집
    "get_analysis_overview": "분석 결과 알려줘",
    "search_findings": "S3 문제 있어?",
    "get_finding": "{fid} 알려줘",
    "top_findings": "가장 위험한 위반이 뭐야?",
    "aggregate": "규칙별로 몇 건이야?",
    # ISMS-P
    "search_ismsp": "2.5.5 알려줘",
    "get_ismsp_result": "2.5.5 판정 결과 알려줘",
    # 조치
    "get_remediation_plan": "조치 계획 알려줘",
    "get_remediation": "{fid} 어떻게 고쳐?",
    "get_fix_guidance": "어떻게 고쳐?",
    # 구조·관측
    "get_graph": "권한 경로 보여줘",
    "get_unused_permissions": "안 쓰는 권한 있어?",
    # 설명
    "explain_view": "그래프 해석하는 방법",
    "explain_term": "CONFIRMED 가 무슨 뜻이야?",
    # 제품 지식
    "search_docs": "이 도구는 뭘 검사해?",
    "read_source": "소스 코드 보여줘",
    "get_source_scope": "무슨 문서를 보고 있어?",
    # 메타
    "get_analyzed_scope": "뭘 봤고 뭘 안 봤어?",
    "list_capabilities": "뭘 할 수 있어?",
    # 가정
    "simulate_narrowing": "권한 줄이면 어떻게 돼?",
}

#: 런타임 관측 데이터가 있어야만 부를 수 있는 도구.
NEEDS_RUNTIME = {"simulate_narrowing", "get_unused_permissions"}


def test_every_tool_has_a_question():
    """`TOOLS` 에 있는데 질문이 없으면 그 도구는 영영 닿지 않는다.

    이 시험이 목록 대조가 아니라 **순회**인 것이 핵심이다. 새 도구를 만든
    사람이 등록을 잊으면 여기서 먼저 걸린다.
    """
    missing = sorted(set(TOOLS) - set(REACHING_QUESTIONS))
    assert not missing, f"도달 질문이 없는 도구: {missing}"

    stale = sorted(set(REACHING_QUESTIONS) - set(TOOLS))
    assert not stale, f"존재하지 않는 도구의 질문: {stale}"


@pytest.mark.parametrize("tool", sorted(set(TOOLS) - NEEDS_RUNTIME))
def test_tool_is_reachable_from_the_ladder(
    tool: str, ctx: ToolContext, finding_id: str
):
    """결정론 사다리만으로 그 도구에 닿는가.

    LLM 이 부르는 것은 세지 않는다. LLM 이 없어도 동작해야 하고, 무엇보다
    LLM 이 도구를 고르게 두면 그 선택 자체가 검증 대상이 되기 때문이다.
    """
    question = REACHING_QUESTIONS[tool].format(fid=finding_id)
    turn = answer(question, ctx)
    called = [c["tool"] for c in turn["toolCalls"]]

    assert tool in called, (
        f"'{question}' 로 {tool} 에 닿지 못했다. 실제 호출: {called} · "
        f"사다리: {turn['ladder']}"
    )


@pytest.mark.parametrize("tool", sorted(NEEDS_RUNTIME))
def test_runtime_tool_is_reachable(tool: str, runtime_ctx: ToolContext):
    """관측 데이터가 있을 때 런타임 전용 도구에 닿는가."""
    question = REACHING_QUESTIONS[tool]
    turn = answer(question, runtime_ctx)
    called = [c["tool"] for c in turn["toolCalls"]]

    assert tool in called, (
        f"'{question}' 로 {tool} 에 닿지 못했다. 실제 호출: {called} · "
        f"사다리: {turn['ladder']}"
    )


def test_runtime_only_tool_stays_silent_without_data(ctx: ToolContext):
    """관측 데이터가 없으면 `simulate_narrowing` 을 부르지 않는다.

    "무엇으로 줄일 것인가"를 지어내면 그것이 곧 할루시네이션이다.
    닿을 수 있다는 것과 아무 때나 부른다는 것은 다르다.
    """
    turn = answer("권한 줄이면 어떻게 돼?", ctx)
    called = [c["tool"] for c in turn["toolCalls"]]
    assert "simulate_narrowing" not in called, called
    # 그래도 빈손이 되지는 않는다.
    assert turn["claims"]


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_reaching_question_produces_an_answer(
    tool: str, ctx: ToolContext, runtime_ctx: ToolContext, finding_id: str
):
    """닿기만 하고 답이 안 나오면 소용없다.

    모든 도달 질문은 문장이 있는 응답을 만들어야 하며, 지어낸 문장이
    섞이면 안 된다(HR = 0).
    """
    target = runtime_ctx if tool in NEEDS_RUNTIME else ctx
    question = REACHING_QUESTIONS[tool].format(fid=finding_id)
    turn = answer(question, target)

    assert turn["claims"], f"'{question}' 가 빈손 응답을 냈다"
    assert any(c["text"].strip() for c in turn["claims"])
    assert turn["trust"]["hr"] == 0.0, turn["trust"]


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_reaching_question_is_never_blocked(
    tool: str, ctx: ToolContext, finding_id: str
):
    """정상 질문이 차단 게이트에 걸리면 안 된다."""
    from analyzer.ismsp import chat_gate as gate

    question = REACHING_QUESTIONS[tool].format(fid=finding_id)
    verdict = gate.check(question)
    assert not verdict.blocked, (question, verdict.code)
