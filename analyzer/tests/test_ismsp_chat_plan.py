"""조사 계획 단계 — **정규식이 못 알아들은 질문을 LLM 이 받는다.** (v6 층 2)

왜 이 시험이 있는가:

  "무엇을 조사할지" 를 손으로 쓴 정규식 20개가 정해 왔다. 현실 표본
  47문항에서 66%가 어느 정규식에도 걸리지 않았고, 걸리지 않으면 검색으로
  새어 낱말만 겹치는 항목이 답으로 나갔다.

  계획 단계는 그 구멍을 메우되 **아무것도 위태롭게 하지 않아야** 한다.
  아래 시험들이 그 경계를 고정한다.

    ① LLM 이 없으면 지금과 똑같이 동작한다 (나빠질 수 없음)
    ② LLM 이 죽거나 헛소리를 해도 답은 나온다
    ③ 없는 도구·잘못된 인자는 실행되지 않는다
    ④ 예산을 넘겨 쓰지 않는다 (마지막 단이 굶으면 근거 없는 문장이 나온다)
    ⑤ 판정은 여전히 결정론 — 계획은 근거를 모을 뿐이다
"""
from __future__ import annotations

import json
import os

import pytest

from analyzer.ismsp import chat_plan
from analyzer.ismsp.chat_agent import MAX_TOOL_CALLS, answer
from analyzer.ismsp.chat_retrieve import build_retriever
from analyzer.ismsp.chat_tools import ToolContext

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


def fake_planner(*calls: tuple[str, dict]):
    """정해진 도구 호출을 돌려주는 가짜 LLM.

    실제 모델 없이 배선을 검사한다 — API 키가 없는 CI 에서도 돈다.
    """
    payload = json.dumps(
        {"calls": [{"tool": name, "args": args} for name, args in calls]},
        ensure_ascii=False,
    )

    def planner(messages: dict[str, str]) -> str:
        planner.seen.append(messages)                      # type: ignore[attr-defined]
        return payload

    planner.seen = []                                      # type: ignore[attr-defined]
    return planner


# ─────────────────────────────────────────────────────────────
# 계획 해석
# ─────────────────────────────────────────────────────────────


class TestParsePlan:
    def test_정상_JSON(self):
        plan = chat_plan.parse_plan(
            '{"calls": [{"tool": "top_findings", "args": {"limit": 3}}]}'
        )
        assert [(p.tool, p.args) for p in plan] == [("top_findings", {"limit": 3})]

    def test_코드펜스를_벗긴다(self):
        raw = '```json\n{"calls": [{"tool": "get_analysis_overview", "args": {}}]}\n```'
        assert [p.tool for p in chat_plan.parse_plan(raw)] == ["get_analysis_overview"]

    def test_앞뒤_잡텍스트를_견딘다(self):
        raw = '알겠습니다. {"calls": [{"tool": "aggregate", "args": {"dimension": "rule"}}]} 입니다'
        assert [p.tool for p in chat_plan.parse_plan(raw)] == ["aggregate"]

    def test_없는_도구는_버린다(self):
        """`call()` 도 막지만, 버려질 호출로 예산을 태우지 않는 편이 낫다."""
        raw = '{"calls": [{"tool": "rm_rf", "args": {}}, {"tool": "top_findings", "args": {}}]}'
        assert [p.tool for p in chat_plan.parse_plan(raw)] == ["top_findings"]

    @pytest.mark.parametrize(
        "raw",
        ["", "그냥 텍스트", "{}", '{"calls": "아니오"}', None, "{잘못된 json"],
    )
    def test_형식이_어긋나면_빈_계획(self, raw):
        """예외를 던지지 않는다 — 계획이 실패해도 사다리가 답을 만든다."""
        assert chat_plan.parse_plan(raw) == []

    def test_상한을_넘기지_않는다(self):
        raw = json.dumps({"calls": [{"tool": "top_findings", "args": {}}] * 20})
        assert len(chat_plan.parse_plan(raw)) == chat_plan.MAX_PLANNED_CALLS


# ─────────────────────────────────────────────────────────────
# 계획 메시지
# ─────────────────────────────────────────────────────────────


class TestPlanMessages:
    def test_이미_부른_도구를_알려준다(self):
        """알려주지 않으면 사다리가 방금 부른 것을 다시 부르며 예산만 태운다."""
        messages = chat_plan.build_plan_messages(
            "뭐가 문제야?",
            specs=[{"name": "top_findings"}],
            already=["search_findings", "get_analysis_overview"],
        )
        assert "search_findings" in messages["user"]

    def test_지시대명사_해소를_전달한다(self):
        messages = chat_plan.build_plan_messages(
            "그거 왜 위험해?",
            specs=[],
            resolution={"resolvedReferences": [
                {"surface": "그거", "resolved": "ADMIN-WILDCARD-0b505244"}
            ]},
        )
        assert "ADMIN-WILDCARD-0b505244" in messages["user"]

    def test_판정하지_말라고_지시한다(self):
        messages = chat_plan.build_plan_messages("뭐가 문제야?", specs=[])
        assert "판정하지 않습니다" in messages["system"]


# ─────────────────────────────────────────────────────────────
# 실제 응답에 미치는 영향
# ─────────────────────────────────────────────────────────────


class TestAnswerIntegration:
    #: 정규식이 못 알아듣는 질문. 이 자리가 v6 의 존재 이유다.
    UNSEEN = "우리 인프라 안전해?"

    def test_계획이_없으면_지금과_같다(self, ctx: ToolContext):
        """**나빠질 수 없는 구조**를 고정한다."""
        base = answer(self.UNSEEN, ctx)
        assert base["claims"]
        assert base["trust"]["hr"] == 0.0

    def test_계획이_근거를_더한다(self, ctx: ToolContext):
        planner = fake_planner(("aggregate", {"dimension": "severity"}))
        turn = answer(self.UNSEEN, ctx, planner=planner)

        assert "LP" in turn["ladder"], turn["ladder"]
        assert "aggregate" in [c["tool"] for c in turn["toolCalls"]]
        assert turn["trust"]["hr"] == 0.0

    def test_계획이_죽어도_답은_나온다(self, ctx: ToolContext):
        def broken(_messages):
            raise RuntimeError("LLM 장애")

        turn = answer(self.UNSEEN, ctx, planner=broken)
        assert turn["claims"]
        assert turn["trust"]["hr"] == 0.0

    def test_계획이_헛소리를_해도_답은_나온다(self, ctx: ToolContext):
        turn = answer(self.UNSEEN, ctx, planner=lambda _m: "몰라요")
        assert turn["claims"]
        assert turn["trust"]["hr"] == 0.0

    def test_없는_도구를_불러도_안전하다(self, ctx: ToolContext):
        planner = fake_planner(("드롭테이블", {}), ("top_findings", {"limit": 2}))
        turn = answer(self.UNSEEN, ctx, planner=planner)

        called = [c["tool"] for c in turn["toolCalls"]]
        assert "드롭테이블" not in called
        assert turn["trust"]["hr"] == 0.0

    def test_예산을_넘겨_쓰지_않는다(self, ctx: ToolContext):
        """마지막 단(L6)이 굶으면 근거 없는 "0건" 이 나갔던 사고가 있었다."""
        planner = fake_planner(*[("top_findings", {"limit": n}) for n in range(1, 9)])
        turn = answer(self.UNSEEN, ctx, planner=planner)

        assert turn["trust"]["toolCalls"] <= MAX_TOOL_CALLS
        assert turn["trust"]["hr"] == 0.0
        for claim in turn["claims"]:
            if claim["kind"] in ("FACT", "ABSENCE"):
                assert all(claim["evidenceIds"]), claim["text"]

    def test_한_가지를_명확히_물으면_계획을_돌리지_않는다(self, ctx: ToolContext):
        """이미 정확한 경로에 왕복을 더하지 않는다 — 지연은 공짜가 아니다."""
        planner = fake_planner(("get_analysis_overview", {}))
        answer("어떻게 고쳐?", ctx, planner=planner)
        assert planner.seen == []                          # type: ignore[attr-defined]

    def test_복합_질문에는_계획을_돌린다(self, ctx: ToolContext):
        planner = fake_planner(("get_graph", {}))
        answer("가장 위험한게 뭐고 어떻게 고쳐?", ctx, planner=planner)
        assert planner.seen                                # type: ignore[attr-defined]

    def test_판정은_여전히_결정론이다(self, ctx: ToolContext):
        """계획이 무엇을 모으든 CONFIRMED/POTENTIAL 은 엔진 값 그대로다."""
        planner = fake_planner(("top_findings", {"limit": 5}))
        turn = answer("가장 위험한 위반이 뭐고 몇 건이야?", ctx, planner=planner)

        tiers = {
            f.get("tier")
            for f in (ctx.analysis.get("findings") or [])
        }
        text = " ".join(c["text"] + c.get("canonicalText", "") for c in turn["claims"])
        for word in ("CONFIRMED", "POTENTIAL"):
            if word in text:
                assert word in tiers, f"엔진에 없는 판정어가 나왔다: {word}"


class TestDeadline:
    """**시간이 없으면 답을 버리지 말고 줄여서 낸다.**

    무엇이 잘못됐었나:
      사다리는 단계마다 남은 시간을 확인하는데 **검증(G5 심판자)은 확인하지
      않았다.** 심판은 문장마다 LLM 왕복 1회다. 조사에 시간을 다 쓰고도
      심판을 계속 돌다 요청 전체가 타임아웃으로 죽었고, 사용자는 화면에서
      이것만 봤다.

          질문 처리 실패
          응답 생성이 제한 시간을 넘겨 중단했습니다.

      결정론 경로는 같은 질문을 **122ms** 에 답해두었는데 그것까지 함께
      버려진 것이다. 사다리 바닥을 둔 의미가 없어진다.
    """

    def test_시간이_없으면_심판자를_부르지_않는다(self, ctx: ToolContext):
        calls: list[str] = []

        def judge(claim, evidence_text):
            calls.append(claim.canonical_text)
            return True

        def provider(question, specs, **kwargs):
            return {"claims": [{
                "kind": "GENERAL",
                "canonicalText": "일반적으로 최소권한 원칙은 …",
                "text": "일반적으로 최소권한 원칙은 …",
                "evidenceIds": [],
            }]}

        turn = answer(
            "어떻게 고쳐?", ctx,
            provider=provider, judge=judge,
            deadline=lambda: True,          # 처음부터 시간 초과
        )

        assert calls == [], f"시간이 없는데 심판자를 {len(calls)}회 불렀다"
        # **그래도 답은 나온다.**
        assert turn["claims"]
        assert turn["trust"]["hr"] == 0.0
