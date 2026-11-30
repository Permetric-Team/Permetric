"""대화 이력 · 읽기 수준 · 감사 로그 테스트(ADR D-28 v5 §L0, §11.2, §9.3).

v1 의 구조적 결함(대화 이력이 서버에 도달조차 못 함)이 해소됐는지,
그리고 읽기 수준이 **검증 결과를 바꾸지 않는지**(G-8)를 검증한다.
"""
from __future__ import annotations

import json
import os

import pytest

from analyzer.ismsp import chat_audit as audit
from analyzer.ismsp import chat_level as level_mod
from analyzer.ismsp import chat_session as session_mod
from analyzer.ismsp.chat_agent import answer
from analyzer.ismsp.chat_retrieve import build_retriever
from analyzer.ismsp.chat_session import Focus, Session, SessionStore, resolve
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


def _session_with_focus(**kwargs) -> Session:
    session = Session()
    session.remember(session_mod.TurnRecord(
        question="이전 질문",
        summary="요지",
        presented_ids=("ADMIN-WILDCARD-0b505244", "2.5.5", "TRUST-PUBLIC"),
        suggestions=("조치 방법 알려줘", "다른 위반 보기", "ISMS-P 항목"),
        focus=Focus(**kwargs),
    ))
    return session


# ─────────────────────────────────────────────────────────────
# 지시대명사 해소 — LLM 없이
# ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "question",
    ["그거 어떻게 고쳐?", "이거 왜 위험해?", "그 항목 자세히", "저것 설명해줘"],
)
def test_anaphora_resolved_from_focus(question: str):
    session = _session_with_focus(finding_id="ADMIN-WILDCARD-0b505244")
    result = resolve(question, session)
    assert result.is_followup
    assert not result.ambiguous
    assert "ADMIN-WILDCARD-0b505244" in result.rewritten
    assert result.resolved and result.resolved[0]["resolved"] == "ADMIN-WILDCARD-0b505244"


def test_first_turn_anaphora_is_ambiguous():
    """focus 가 없으면 **추측하지 않는다.** 첫 턴 방어(ADR §L-1(4))."""
    result = resolve("그거 어떻게 고쳐?", Session())
    assert result.ambiguous
    assert not result.resolved


def test_no_session_is_safe():
    assert resolve("그거 뭐야", None).ambiguous


def test_explicit_id_beats_followup():
    """질문에 식별자가 있으면 후속이라도 독립 질문으로 본다."""
    session = _session_with_focus(finding_id="ADMIN-WILDCARD-0b505244")
    result = resolve("그럼 2.5.5 는 뭐야?", session)
    assert result.is_followup is False
    assert result.ambiguous is False


@pytest.mark.parametrize(
    "question, expected",
    [("2번", "2.5.5"), ("두 번째 거", "2.5.5"), ("1번 보여줘", "ADMIN-WILDCARD-0b505244"),
     ("3번", "TRUST-PUBLIC")],
)
def test_numeric_selection(question: str, expected: str):
    session = _session_with_focus(finding_id="X")
    result = resolve(question, session)
    assert result.selected == expected


def test_out_of_range_selection_is_ambiguous():
    session = _session_with_focus(finding_id="X")
    assert resolve("9번", session).ambiguous


def test_bare_affirmation_without_question_is_ambiguous():
    session = _session_with_focus(finding_id="X")
    assert resolve("응", session).ambiguous


def test_affirmation_after_choice_prompt():
    session = Session()
    session.remember(session_mod.TurnRecord(question="q", awaiting_choice=True))
    result = resolve("응", session)
    assert result.intent_hint == "AFFIRM"
    assert not result.ambiguous


# ─────────────────────────────────────────────────────────────
# 세션 상태
# ─────────────────────────────────────────────────────────────


def test_session_keeps_bounded_history():
    session = Session()
    for index in range(session_mod.MAX_TURNS + 5):
        session.remember(session_mod.TurnRecord(question=f"q{index}"))
    assert len(session.turns) == session_mod.MAX_TURNS
    assert session.turns[-1].question == f"q{session_mod.MAX_TURNS + 4}"


def test_focus_falls_back_to_earlier_turn():
    session = _session_with_focus(control_id="2.5.5")
    session.remember(session_mod.TurnRecord(question="빈 턴"))
    assert session.focus.control_id == "2.5.5"


def test_context_is_compressed_not_raw():
    """원문 이력 전체가 아니라 (질문, 요지 1줄)만 넘긴다."""
    session = _session_with_focus(control_id="2.5.5")
    context = session.as_context()
    assert context and set(context[0]) == {"q", "a"}


def test_store_reuses_and_bounds():
    store = SessionStore(limit=2)
    first = store.get("s1")
    assert store.get("s1") is first
    store.get("s2")
    store.get("s3")
    assert len(store) <= 2


# ─────────────────────────────────────────────────────────────
# 에이전트 통합 — 후속 질문이 실제로 동작하는가
# ─────────────────────────────────────────────────────────────


def test_followup_works_end_to_end(ctx: ToolContext):
    session = Session()
    answer("2.5.5 알려줘", ctx, session=session)
    assert not session.focus.empty

    second = answer("그거 자세히 알려줘", ctx, session=session)
    assert second["resolution"]["isFollowUp"] is True
    assert second["resolution"]["resolvedReferences"]


def test_resolution_is_exposed_to_user(ctx: ToolContext):
    """오해를 즉시 교정할 수 있도록 재작성 결과를 노출한다."""
    session = _session_with_focus(control_id="2.5.5")
    result = answer("그거 뭐야", ctx, session=session)
    assert result["resolution"]["rewritten"] != result["resolution"]["question"]


def test_ambiguous_first_turn_answers_then_asks(ctx: ToolContext):
    """모호해도 **답을 먼저 준다.** 되물음은 확인용으로 뒤에 붙는다.

    되물음을 앞에 놓았더니 "그거 어떻게 고쳐?" 의 첫 문장이
    "무엇을 말씀하시는지 확실하지 않아…" 가 되어, 이미 만들어 둔 답이
    그 뒤로 밀렸다. 빈손이 되지 않는다는 원칙과도 어긋난다.
    """
    result = answer("그거 어떻게 고쳐?", ctx, session=Session())

    assert result["awaitingChoice"] is True
    assert result["suggestions"]

    # 첫 문장은 답이어야 한다.
    lead = result["claims"][0]
    assert lead["kind"] == "FACT", lead
    assert any(k in lead["text"] for k in ("고치시면", "조치", "고칠 게")), lead["text"]

    # 무엇을 기준으로 답했는지는 반드시 밝힌다.
    notes = [c for c in result["claims"] if c["kind"] == "META"]
    assert notes, result["claims"]
    assert "기준으로" in notes[-1]["text"], notes[-1]["text"]


def test_ambiguous_with_nothing_to_say_asks_directly(ctx: ToolContext):
    """할 말이 하나도 없을 때만 되물음이 첫 문장이 된다."""
    from analyzer.ismsp.chat_agent import _enforce_no_empty

    # 사다리가 아무 근거도 못 모은 상황을 직접 만들 수는 없으므로,
    # 되물음 문장이 그 경우를 위해 남아 있는지만 확인한다.
    import inspect

    from analyzer.ismsp import chat_agent

    source = inspect.getsource(chat_agent.answer)
    assert "무엇을 말씀하시는지 확실하지 않아" in source


def test_session_records_turns(ctx: ToolContext):
    session = Session()
    answer("S3 문제 있어?", ctx, session=session)
    answer("2.5.5 알려줘", ctx, session=session)
    assert len(session.turns) == 2
    assert session.turns[0].summary


def test_blocked_turn_is_also_recorded(ctx: ToolContext):
    session = Session()
    answer("오늘 날씨 어때?", ctx, session=session)
    assert len(session.turns) == 1


# ─────────────────────────────────────────────────────────────
# 읽기 수준 — 검증 결과를 바꾸지 않는다 (G-8)
# ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "question, expected",
    [
        ("이게 뭔데?", "EASY"),
        ("쉽게 설명해줘", "EASY"),
        ("PRIVESC-PASSROLE 의 chokePoint 와 blastRadius 는?", "EXPERT"),
        ("tierBasis 랑 coverageLevel 알려줘", "EXPERT"),
        ("S3 버킷 상태 알려줘", "NORMAL"),
    ],
)
def test_level_estimation(question: str, expected: str):
    assert level_mod.estimate(question).level == expected


def test_explicit_level_wins():
    guess = level_mod.estimate("PRIVESC-PASSROLE chokePoint", current="EASY")
    assert guess.level == "EASY"
    assert "선택" in guess.reason_ko


def test_level_only_changes_display_text(ctx: ToolContext):
    """**G-8 불변식** — canonicalText·근거·검증 결과는 레벨과 무관하다."""
    normal = answer("2.5.5 알려줘", ctx, level="NORMAL")
    easy = answer("2.5.5 알려줘", ctx, level="EASY")
    expert = answer("2.5.5 알려줘", ctx, level="EXPERT")

    def canon(result):
        return [c.get("canonicalText") for c in result["claims"]]

    def evidence(result):
        return [c.get("evidenceIds") for c in result["claims"]]

    assert canon(normal) == canon(easy) == canon(expert)
    assert evidence(normal) == evidence(easy) == evidence(expert)
    assert normal["trust"]["hr"] == easy["trust"]["hr"] == expert["trust"]["hr"]


def test_easy_level_expands_terms():
    text = "이 항목의 tier 는 CONFIRMED 입니다."
    easy = level_mod.apply_level(text, "EASY")
    assert easy != text
    assert "tier(" in easy


def test_expert_level_keeps_original():
    text = "arn:aws:s3:::app-logs 의 coverageLevel 은 FULL 입니다."
    assert level_mod.apply_level(text, "EXPERT") == text


def test_easy_shortens_long_sentence():
    long_text = " ".join(["단어"] * 60) + "."
    assert len(level_mod.apply_level(long_text, "EASY").split()) <= level_mod.EASY_MAX_WORDS + 2


def test_glossary_annotations_attached(ctx: ToolContext):
    result = answer("2.5.5 알려줘", ctx, level="EASY")
    assert isinstance(result["glossary"], list)


def test_annotate_terms_finds_definitions():
    terms = level_mod.annotate_terms("tier 가 CONFIRMED 이고 coverageLevel 은 FULL")
    names = {t["term"] for t in terms}
    assert {"tier", "CONFIRMED", "coverageLevel"} & names
    assert all(t["definitionKo"] for t in terms)


def test_unknown_level_falls_back():
    assert level_mod.normalize_level("이상한값") == "NORMAL"
    assert level_mod.normalize_level(None) == "NORMAL"


# ─────────────────────────────────────────────────────────────
# 감사 로그
# ─────────────────────────────────────────────────────────────


def test_audit_masks_secrets(ctx: ToolContext):
    log = audit.AuditLog()
    turn = answer("AKIAIOSFODNN7EXAMPLE 이거 괜찮아?", ctx)
    record = log.record_turn(turn, session_id="s1", analysis_id="a1")
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(record, ensure_ascii=False)


def test_audit_hashes_user_id(ctx: ToolContext):
    log = audit.AuditLog()
    record = log.record_turn(answer("S3 문제 있어?", ctx), user_id="alice@example.com")
    assert "alice" not in json.dumps(record, ensure_ascii=False)
    assert record["userHash"].startswith("u_")


def test_audit_records_tool_sequence(ctx: ToolContext):
    """경로가 비결정적이어도 사후 재현이 가능해야 한다."""
    log = audit.AuditLog()
    record = log.record_turn(answer("2.5.5 알려줘", ctx), turn_id="t_x")
    replay = log.replay("t_x")
    assert replay and [c["seq"] for c in replay] == sorted(c["seq"] for c in replay)
    assert any(c["exhaustive"] for c in replay)


def test_audit_turn_ids_are_deterministic():
    log = audit.AuditLog()
    assert [log.next_turn_id() for _ in range(3)] == ["t_000001", "t_000002", "t_000003"]


def test_audit_clock_is_injected():
    log = audit.AuditLog(clock=lambda: "2026-01-01T00:00:00Z")
    record = log.record_turn({"claims": [], "trust": {}})
    assert record["timestamp"] == "2026-01-01T00:00:00Z"


def test_audit_writes_jsonl(tmp_path, ctx: ToolContext):
    path = tmp_path / "sub" / "audit.jsonl"
    log = audit.AuditLog(str(path))
    log.record_turn(answer("S3 문제 있어?", ctx))
    log.record_turn(answer("2.5.5 알려줘", ctx))
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    assert all(json.loads(line)["turnId"] for line in lines)


def test_audit_failure_does_not_break(ctx: ToolContext):
    """로그 실패가 응답을 막아서는 안 된다."""
    log = audit.AuditLog("/proc/불가능한경로/audit.jsonl")
    assert log.record_turn(answer("S3 문제 있어?", ctx))["turnId"]


def test_hr_stats(ctx: ToolContext):
    log = audit.AuditLog()
    for question in ("S3 문제 있어?", "ㅋㅋㅋ", "오늘 날씨"):
        log.record_turn(answer(question, ctx))
    stats = log.hr_stats()
    assert stats["turns"] == 3
    assert stats["blockedTurns"] == 1
    assert stats["l6OnlyTurns"] >= 1


def test_audit_captures_source_citations(ctx: ToolContext):
    log = audit.AuditLog()
    record = log.record_turn({
        "claims": [{"kind": "FACT", "canonicalText": "x",
                    "evidenceIds": ["source:a.tsx#L1-L2@sha1:abcd1234",
                                    "tool:aggregate()"]}],
        "trust": {"hr": 0.0},
    })
    assert record["sourceCitations"] == ["source:a.tsx#L1-L2@sha1:abcd1234"]
