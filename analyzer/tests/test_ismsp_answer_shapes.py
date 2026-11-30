"""답변 형태 골든셋 — **질문에 실제로 답했는가**.

검색 골든셋과 검사하는 것이 다르다.

    검색 골든셋   올바른 근거를 찾았는가
    여기          찾은 근거로 질문에 답했는가

이 구분이 없어서 같은 실패가 네 번 반복됐다. 도구는 정확히 호출됐고 근거도
다 모였는데, **앞에 선 문장이 질문에 답하지 않았다.** 첫 문장을 사다리 실행
순서가 정했기 때문이다 — 단계를 하나 추가하면 다른 질문의 답이 조용히
바뀌는 구조였다.

지금은 질문 의도가 정한다(`detect_intents`). 이 파일은 그 규약을 표현이
바뀌어도 유지되도록 고정한다.
"""
from __future__ import annotations

import json
import os

import pytest
import yaml

from analyzer.ismsp.chat_agent import INTENTS, answer, detect_intents
from analyzer.ismsp.chat_retrieve import build_retriever
from analyzer.ismsp.chat_tools import ToolContext

_SHAPES = os.path.join(
    os.path.dirname(__file__), "..", "ismsp", "answer_shapes.yaml"
)
_REPORT = os.path.join(
    os.path.dirname(__file__), "..", "..", "reports", "repo10-iam-chain.json"
)


def _load_cases() -> list[dict]:
    with open(os.path.abspath(_SHAPES), encoding="utf-8") as handle:
        return yaml.safe_load(handle)["cases"]


CASES = _load_cases()


@pytest.fixture(scope="module")
def ctx() -> ToolContext:
    """런타임 데이터까지 갖춘 분석.

    미사용 권한처럼 관측이 있어야 답할 수 있는 질문이 골든셋에 있으므로,
    한 컨텍스트로 전부 검사하려면 관측 데이터가 있어야 한다.
    """
    with open(os.path.abspath(_REPORT), encoding="utf-8") as handle:
        data = json.load(handle)

    data = dict(data)
    data["mode"] = "RUNTIME_ENHANCED"

    # 실제 판정 엔진은 주체 선언부의 파일·줄을 채운다(`core/model.py`).
    # 픽스처가 이를 비워두면 위치 질문이 늘 "안 담겨 있어요" 로만 답해져,
    # 위치를 **말하는** 경로가 시험되지 않는다.
    for offset, finding in enumerate(data.get("findings") or []):
        finding.setdefault("source_file", "iam.tf")
        finding.setdefault("source_line", 12 + offset)

    principal = ""
    for finding in data.get("findings") or []:
        if finding.get("principal"):
            principal = str(finding["principal"])
            break
    data["unusedPermissions"] = [
        {"principal": principal, "action": "iam:DeleteRole", "state": "UNUSED",
         "grade": "UNUSED", "service": "iam", "removalPriority": "REMOVE"},
        {"principal": principal, "action": "iam:GetRole", "state": "USED",
         "grade": "USED", "service": "iam"},
    ]
    return ToolContext(data, build_retriever(data))


def _ids() -> list[str]:
    return [case["q"] for case in CASES]


# ─────────────────────────────────────────────────────────────
# 골든셋 자체의 건전성
# ─────────────────────────────────────────────────────────────


def test_every_intent_has_cases():
    """의도 하나가 골든셋에 없으면 그 종류의 답은 아무도 지켜보지 않는다.

    `INTENTS` 를 **순회한다.** 손으로 관리하는 목록이면 새 의도가 생겼을 때
    빠뜨리고, 그러면 지금까지와 똑같이 조용히 뚫린다.
    """
    covered = {case["intent"] for case in CASES}
    # 아직 골든셋으로 고정하지 않은 의도는 여기 적고 이유를 남긴다.
    exempt = {
        "whatif",   # 관측 데이터 조합이 까다로워 도달성 시험이 대신 지킨다
        "source",   # 인용 원문은 레포 내용에 따라 달라 형태를 고정하기 어렵다
        "detail",   # finding ID 가 픽스처마다 달라 질문을 고정할 수 없다
        "search",   # 검색 상위 항목은 검색 골든셋이 이미 지킨다
        "doc",      # 소스 발췌는 레포 내용에 따라 달라진다
    }
    missing = sorted(set(INTENTS) - covered - exempt)
    assert not missing, f"골든셋에 없는 의도: {missing}"


def test_cases_declare_known_intents():
    unknown = sorted({c["intent"] for c in CASES} - set(INTENTS))
    assert not unknown, f"알 수 없는 의도: {unknown}"


def test_cases_are_unique():
    questions = [c["q"] for c in CASES]
    assert len(questions) == len(set(questions))


# ─────────────────────────────────────────────────────────────
# 의도 판별
# ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", CASES, ids=_ids())
def test_intent_is_detected_first(case: dict):
    """기대한 의도가 **1순위로** 잡혀야 한다.

    2순위로 잡히면 다른 근거가 있을 때 답이 밀린다 — 실제로 "ISMS-P 조치
    필요한거 몇 개야?" 가 '조치'라는 낱말 때문에 수정 계획으로 답해졌다.
    """
    intents = detect_intents(case["q"])
    assert intents, case["q"]
    assert intents[0] == case["intent"], (case["q"], intents)


# ─────────────────────────────────────────────────────────────
# 실제 답변
# ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", CASES, ids=_ids())
def test_lead_sentence_answers_the_question(case: dict, ctx: ToolContext):
    """**첫 문장**이 질문에 답해야 한다.

    뒤쪽 어딘가에 답이 있는 것으로는 부족하다. 사용자는 첫 문장을 읽고
    답이 됐는지 판단하며, 실제로 그 자리에 엉뚱한 문장이 서 있었다.
    """
    turn = answer(case["q"], ctx)
    assert turn["claims"], f"{case['q']} → 빈손"

    lead = turn["claims"][0]["text"]

    if not case.get("lead"):
        # `lead` 가 없는 항목은 **의도 판별과 금지어**만 고정한다.
        # 답의 표현이 LLM 유무에 따라 달라지는 경우다(예: 일반 용어 정의).
        for token in case.get("forbid") or []:
            assert token not in lead, (case["q"], token, lead)
        return

    assert any(token in lead for token in case["lead"]), (
        f"{case['q']}\n  기대: {case['lead']} 중 하나\n  실제: {lead}"
    )
    for token in case.get("forbid") or []:
        assert token not in lead, (
            f"{case['q']}\n  금지: {token}\n  실제: {lead}"
        )


@pytest.mark.parametrize("case", CASES, ids=_ids())
def test_every_asked_part_is_answered(case: dict, ctx: ToolContext):
    """**물어본 것이 조용히 사라지면 안 된다.**

    첫 문장만 검사하면 복합 질문에서 나머지가 통째로 없어져도 시험이
    통과한다. 실제로 "가장 위험한 게 뭐고 어디 파일에 있고 어떻게
    수정하면 돼?" 가 조치 하나만 답하고 나갔다 — 세 개 중 둘이 사라진
    것인데 그때까지의 어떤 시험도 이를 잡지 못했다.
    """
    wanted = case.get("also") or []
    if not wanted:
        pytest.skip("복합 질문 아님")

    turn = answer(case["q"], ctx)
    texts = [c["text"] for c in turn["claims"]]
    joined = "\n".join(texts)

    for alternatives in wanted:
        assert any(token in joined for token in alternatives), (
            f"{case['q']}\n  답해지지 않은 조각: {alternatives}\n  실제:\n"
            + "\n".join(f"    - {t}" for t in texts)
        )


def test_compound_question_is_split_into_parts():
    """복합 질문은 절마다 다른 것을 묻는 것으로 인식되어야 한다.

    여기가 뚫리면 위 시험도 함께 무의미해지므로 따로 고정한다.
    """
    from analyzer.ismsp.chat_agent import question_parts

    parts = question_parts(
        "너가 생각하기에 가장 위험한게 뭐고 그게 어디파일에 있고 어떻게 수정하면 돼?"
    )
    leading = [p[0] for p in parts if p]
    assert leading == ["rank", "locate", "fix"], parts


@pytest.mark.parametrize(
    "question",
    [
        "무슨 문서를 보고 있어?",   # '-고 있다' 는 진행형이지 연결어미가 아니다
        "뭘 봤고 뭘 안 봤어?",      # 두 절이 같은 것을 묻는다 = 복합 아님
        "어떻게 고쳐?",
        "제일 위험한거 어떻게 고쳐?",
    ],
)
def test_single_ask_stays_single(question: str, ctx: ToolContext):
    """한 가지를 물으면 답도 한 가지 — 복합 처리가 새어나오면 안 된다.

    답을 늘리는 것은 공짜가 아니다. 묻지 않은 문장이 끼면 정작 물어본
    것이 묻힌다.
    """
    turn = answer(question, ctx)
    specific = [
        c for c in turn["claims"]
        if c["kind"] in ("FACT", "ABSENCE", "GENERAL")
    ]
    assert len(specific) <= 3, [c["text"] for c in specific]


@pytest.mark.parametrize("case", CASES, ids=_ids())
def test_expected_tool_is_called(case: dict, ctx: ToolContext):
    tool = case.get("tool")
    if not tool:
        pytest.skip("도구 지정 없음")

    turn = answer(case["q"], ctx)
    called = [c["tool"] for c in turn["toolCalls"]]
    assert tool in called, (case["q"], called, turn["ladder"])


@pytest.mark.parametrize("case", CASES, ids=_ids())
def test_answer_is_grounded(case: dict, ctx: ToolContext):
    """형태가 맞아도 지어낸 문장이면 소용없다."""
    turn = answer(case["q"], ctx)
    assert turn["trust"]["hr"] == 0.0, (case["q"], turn["trust"])
    for claim in turn["claims"]:
        if claim["kind"] in ("FACT", "ABSENCE"):
            assert claim["evidenceIds"], (case["q"], claim["text"])


@pytest.mark.parametrize("case", CASES, ids=_ids())
def test_answer_has_no_empty_slot(case: dict, ctx: ToolContext):
    """값이 빠진 자리는 사용자에게 고장으로 보인다."""
    import re

    holes = (
        re.compile(r"\s{2,}"),
        re.compile(r"볼 건\s*예요"),
        re.compile(r"항목은\s*입니다"),
        re.compile(r"(심각도|판정)\s*\)"),
        re.compile(r"위치는\s*입니다"),
    )
    turn = answer(case["q"], ctx)
    for claim in turn["claims"]:
        for field in ("text", "canonicalText"):
            text = str(claim.get(field) or "")
            for hole in holes:
                assert not hole.search(text), (case["q"], field, text)


def test_no_case_is_blocked(ctx: ToolContext):
    """정상 질문이 차단 게이트에 걸리면 안 된다."""
    from analyzer.ismsp import chat_gate as gate

    blocked = [c["q"] for c in CASES if gate.check(c["q"]).blocked]
    assert not blocked, blocked


def test_budget_exhaustion_never_invents_an_overview(ctx: ToolContext):
    """**도구 예산이 바닥나도 근거 없는 문장을 만들지 않는다.**

    무엇이 잘못됐었나:
      마지막 단(L6)은 `get_analysis_overview()` 로 개요를 받아 요약 문장을
      만든다. 그런데 앞 단들이 도구 호출 예산을 다 쓰면 `Collector` 가
      `("", None)` 을 돌려주는데도 문장은 그대로 만들어졌다. 그 결과
      **위반 7건짜리 분석에서 "확인된 위반은 0건입니다" 가 나갔다.**

      근거도 없고(evidenceIds 가 빈 문자열) 사실도 아니었다. 검사하지 못한
      것을 안전하다고 보고하는 것 — 이 제품이 가장 하지 않기로 한 일이다.
    """
    turn = answer("가장 위험한 위반이 뭐야?", ctx, max_tool_calls=1)

    for claim in turn["claims"]:
        if claim["kind"] in ("FACT", "ABSENCE"):
            assert all(claim["evidenceIds"]), (claim["text"], claim["evidenceIds"])
        assert "0건" not in claim["text"], claim["text"]

    assert turn["trust"]["hr"] == 0.0, turn["trust"]
    # 그래도 빈손은 아니다(G9).
    assert turn["claims"]
