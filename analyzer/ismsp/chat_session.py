"""대화 상태 — 후속 질문 해소(ADR D-28 v5 §L0, §11).

v1 의 구조적 결함:
  `ChatRequestDto` 가 `question` 단일 필드였고 `ValidationPipe({whitelist:true})`
  가 나머지를 제거했다. 대화 이력이 **서버에 도달조차 못 했다.** 화면에는
  말풍선이 쌓이지만 서버 입장에서는 매번 처음 만나는 사람이었다.

이 모듈이 넘기는 것은 원문 이력 전체가 아니라 **압축된 상태**다:
  - 최근 N턴의 (질문, 답변 요지 1줄)
  - 직전 턴이 제시한 근거·항목 ID 목록  ← 지시대명사 해소의 실제 재료
  - focus: 현재 관심 대상(findingId / controlId / rule)

지시대명사 해소는 **결정론으로 먼저 시도**한다. LLM 재작성은 선택이며,
없어도 "그거 어떻게 고쳐?" 같은 흔한 후속 질문이 동작한다.

불변식:
  - 해소 결과를 사용자에게 노출한다(오해 시 즉시 교정 가능해야 한다).
  - focus 가 없으면 추측하지 않고 모호로 표시한다 — 첫 턴 방어(ADR §L-1(4)).
  - 네트워크·random·현재시각 미사용.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .chat_normalize import extract_ids, norm_key

#: 세션이 기억하는 턴 수. 너무 길면 오래된 focus 가 잘못 붙는다.
MAX_TURNS = 8
RECENT_TURNS = 4

#: 지시대명사 — 이 표현이 있으면 focus 를 붙여 재작성한다.
_ANAPHORA = (
    "그거", "그것", "이거", "이것", "저거", "저것", "걔", "얘",
    "그 항목", "이 항목", "그 건", "이 건", "해당 항목", "방금 거", "방금 것",
    "위에 거", "아까 거",
)

#: 지시어 + 가리키는 말. **목록이 아니라 패턴이다.**
#:
#: 손으로 적은 목록은 반드시 빠뜨린다 — 실제로 "그 위협에 대해 설명해" 가
#: 목록에 없어서 지시대명사로 인식되지 않았고, 검색이 낱말만 보고 엉뚱한
#: ISMS-P 통제(3.5.3 정보주체에 대한 통지)를 집어왔다.
_ANAPHORA_RE = re.compile(
    r"(그|이|저|해당|방금|아까|위)\s*"
    r"(거|것|건|항목|위협|문제|위반|취약점|이슈|리스크|규칙|경고|파일|주체|역할)"
)


def anaphora_hits(text: str) -> list[str]:
    """질문 안의 지시 표현들. 목록과 패턴을 함께 본다."""
    found = [word for word in _ANAPHORA if word in (text or "")]
    for match in _ANAPHORA_RE.finditer(text or ""):
        surface = match.group(0)
        if surface not in found:
            found.append(surface)
    return found
#: 문맥 없이도 후속임을 드러내는 표현
_FOLLOWUP_MARKERS = (
    "그럼", "그러면", "그리고", "더 자세히", "자세히", "다시", "또",
    "왜", "어떻게", "방금", "아까",
)
#: 번호 선택 — "2번", "두 번째", "첫번째"
_ORDINAL_WORDS = {
    "첫": 1, "첫번": 1, "첫번째": 1, "첫 번째": 1, "일": 1,
    "두": 2, "두번": 2, "두번째": 2, "두 번째": 2, "둘": 2, "이": 2,
    "세": 3, "세번": 3, "세번째": 3, "세 번째": 3, "셋": 3, "삼": 3,
}
_NUM_SELECT = re.compile(r"(?<![\d.])([1-9])\s*(?:번|번째)")
_WORD_SELECT = re.compile(r"(첫|두|세|셋|둘)\s*번째?")

#: 긍정·부정 응답 — 되묻기 직후에만 의미가 있다.
_AFFIRM = ("응", "어", "네", "예", "그래", "맞아", "ㅇㅇ", "yes", "y", "ok", "오케이")
_DENY = ("아니", "아뇨", "아니요", "노", "ㄴㄴ", "no", "n", "틀려", "아냐")


@dataclass
class Focus:
    """현재 관심 대상. "그거"는 대부분 이것을 가리킨다."""

    finding_id: str = ""
    control_id: str = ""
    rule: str = ""
    label: str = ""

    @property
    def empty(self) -> bool:
        return not (self.finding_id or self.control_id or self.rule)

    def as_dict(self) -> dict[str, Any]:
        return {
            "findingId": self.finding_id or None,
            "controlId": self.control_id or None,
            "rule": self.rule or None,
            "label": self.label or None,
        }

    @property
    def reference(self) -> str:
        """재작성에 끼워 넣을 표현."""
        return self.finding_id or self.control_id or self.rule or self.label


@dataclass
class TurnRecord:
    """한 턴의 압축 기록. 원문 전체가 아니라 요지만 남긴다."""

    question: str
    summary: str = ""
    presented_ids: tuple[str, ...] = ()
    suggestions: tuple[str, ...] = ()
    focus: Focus = field(default_factory=Focus)
    awaiting_choice: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "question": self.question,
            "summary": self.summary,
            "presentedIds": list(self.presented_ids),
            "suggestions": list(self.suggestions),
            "focus": self.focus.as_dict(),
            "awaitingChoice": self.awaiting_choice,
        }


@dataclass
class Resolution:
    """재작성 결과. **사용자에게 노출한다** — 오해를 즉시 교정할 수 있도록."""

    question: str
    rewritten: str
    is_followup: bool = False
    ambiguous: bool = False
    resolved: tuple[dict[str, str], ...] = ()
    selected: str = ""
    intent_hint: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "question": self.question,
            "rewritten": self.rewritten,
            "isFollowUp": self.is_followup,
            "ambiguous": self.ambiguous,
            "resolvedReferences": [dict(r) for r in self.resolved],
            "selected": self.selected or None,
            "intentHint": self.intent_hint or None,
        }


@dataclass
class Session:
    """대화 1건. 분석 1건에 종속된다."""

    session_id: str = ""
    analysis_id: str = ""
    level: str = "NORMAL"
    shape: str = ""
    turns: list[TurnRecord] = field(default_factory=list)

    # ── 상태 ────────────────────────────────────────────────

    @property
    def focus(self) -> Focus:
        for turn in reversed(self.turns):
            if not turn.focus.empty:
                return turn.focus
        return Focus()

    @property
    def last(self) -> TurnRecord | None:
        return self.turns[-1] if self.turns else None

    @property
    def presented_ids(self) -> tuple[str, ...]:
        return self.last.presented_ids if self.last else ()

    def recent(self, count: int = RECENT_TURNS) -> list[TurnRecord]:
        return self.turns[-count:]

    def remember(self, record: TurnRecord) -> None:
        self.turns.append(record)
        if len(self.turns) > MAX_TURNS:
            del self.turns[: len(self.turns) - MAX_TURNS]

    def as_context(self) -> list[dict[str, str]]:
        """LLM 에 넘길 압축 이력. 원문 전체를 넘기지 않는다."""
        return [
            {"q": t.question, "a": t.summary}
            for t in self.recent()
            if t.question
        ]


# ─────────────────────────────────────────────────────────────
# 해소
# ─────────────────────────────────────────────────────────────


def _selection_index(question: str) -> int:
    match = _NUM_SELECT.search(question)
    if match:
        return int(match.group(1))
    match = _WORD_SELECT.search(question)
    if match:
        return _ORDINAL_WORDS.get(match.group(1), 0)
    return 0


def _is_affirmation(question: str) -> str:
    key = norm_key(question)
    if not key or len(key) > 6:
        return ""
    if any(key == norm_key(w) for w in _AFFIRM):
        return "AFFIRM"
    if any(key == norm_key(w) for w in _DENY):
        return "DENY"
    return ""


def resolve(question: str, session: Session | None) -> Resolution:
    """지시대명사·번호 선택을 결정론으로 해소한다.

    LLM 없이 동작한다. "그거 어떻게 고쳐?" 같은 흔한 후속 질문이 여기서 풀린다.

    **focus 가 없는 상태에서 지시대명사가 오면 추측하지 않는다.** 첫 턴에
    "그거 뭐야?"를 받으면 모호로 표시해 선택지를 제시해야 한다(ADR §L-1(4)).
    """
    text = (question or "").strip()
    if session is None:
        session = Session()

    resolved: list[dict[str, str]] = []
    rewritten = text
    ambiguous = False
    selected = ""
    intent_hint = ""

    # 1) 긍정·부정 — 직전 턴이 되묻기였을 때만 의미가 있다
    stance = _is_affirmation(text)
    if stance:
        if session.last and session.last.awaiting_choice:
            intent_hint = stance
            rewritten = f"직전 질문에 대한 응답: {stance}"
        else:
            ambiguous = True
            intent_hint = "BARE_AFFIRMATION"

    # 2) 번호 선택 — 직전 턴이 제시한 항목·칩을 가리킨다
    index = _selection_index(text)
    if index:
        pool = session.last.presented_ids if session.last else ()
        chips = session.last.suggestions if session.last else ()
        if pool and index <= len(pool):
            selected = pool[index - 1]
            resolved.append({"surface": f"{index}번", "resolved": selected})
            rewritten = f"{selected} 에 대해: {text}"
        elif chips and index <= len(chips):
            selected = chips[index - 1]
            resolved.append({"surface": f"{index}번", "resolved": selected})
            rewritten = selected
        else:
            ambiguous = True

    # 3) 지시대명사 — focus 로 치환
    hits = anaphora_hits(text)
    if hits:
        focus = session.focus
        if focus.empty:
            # 첫 턴 방어 — 지어내지 않는다.
            ambiguous = True
        else:
            target = focus.reference
            for word in hits:
                rewritten = rewritten.replace(word, target)
                resolved.append({"surface": word, "resolved": target})

    is_followup = bool(
        hits or index or stance
        or any(marker in text for marker in _FOLLOWUP_MARKERS)
    )
    # 질문에 자체 식별자가 있으면 후속이라도 독립 질문으로 본다.
    if extract_ids(text):
        is_followup = False
        ambiguous = False

    return Resolution(
        question=text,
        rewritten=rewritten.strip() or text,
        is_followup=is_followup,
        ambiguous=ambiguous,
        resolved=tuple(resolved),
        selected=selected,
        intent_hint=intent_hint,
    )


# ─────────────────────────────────────────────────────────────
# 턴 기록 만들기
# ─────────────────────────────────────────────────────────────


def focus_from_turn(turn: dict[str, Any]) -> Focus:
    """응답에서 다음 턴이 쓸 focus 를 뽑는다.

    가장 앞의 구체적 항목이 관심 대상이다 — 사용자는 보통 첫 항목을 가리킨다.
    """
    for claim in turn.get("claims") or []:
        for evidence_id in claim.get("evidenceIds") or []:
            match = re.search(r"findingId=([^,)]+)", evidence_id)
            if match:
                return Focus(finding_id=match.group(1), label=claim.get("text", "")[:40])
            match = re.search(r"controlId=([^,)]+)", evidence_id)
            if match:
                return Focus(control_id=match.group(1), label=claim.get("text", "")[:40])
        slots = extract_ids(claim.get("canonicalText") or claim.get("text") or "")
        if slots.get("findingId"):
            return Focus(finding_id=slots["findingId"][0], label=claim.get("text", "")[:40])
        if slots.get("controlId"):
            return Focus(control_id=slots["controlId"][0], label=claim.get("text", "")[:40])
        if slots.get("ruleId"):
            return Focus(rule=slots["ruleId"][0], label=claim.get("text", "")[:40])
    return Focus()


def presented_ids_from_turn(turn: dict[str, Any]) -> tuple[str, ...]:
    """이번 턴이 사용자에게 실제로 보여준 항목 ID — 번호 선택의 대상."""
    out: list[str] = []
    for claim in turn.get("claims") or []:
        for kind in ("findingId", "controlId", "ruleId"):
            for value in extract_ids(claim.get("canonicalText") or "").get(kind, ()):
                if value not in out:
                    out.append(value)
    return tuple(out)


def summarize_turn(turn: dict[str, Any]) -> str:
    """이력에 남길 한 줄 요지. 원문을 통째로 쌓지 않는다."""
    claims = turn.get("claims") or []
    if not claims:
        return ""
    return str(claims[0].get("text") or "")[:120]


def record_turn(question: str, turn: dict[str, Any]) -> TurnRecord:
    return TurnRecord(
        question=question,
        summary=summarize_turn(turn),
        presented_ids=presented_ids_from_turn(turn),
        suggestions=tuple(turn.get("suggestions") or []),
        focus=focus_from_turn(turn),
        awaiting_choice=bool(turn.get("awaitingChoice")),
    )


# ─────────────────────────────────────────────────────────────
# 세션 저장소 (인메모리 — 상주 워커 전제)
# ─────────────────────────────────────────────────────────────


class SessionStore:
    """대화 세션 보관. 상주 워커에서만 의미가 있다.

    프로세스가 요청마다 뜨면 이력이 유지되지 않는다 — 그래서 상주 워커(S5)가
    선행되어야 한다.
    """

    def __init__(self, *, limit: int = 200) -> None:
        self._sessions: dict[str, Session] = {}
        self._limit = limit

    def get(self, session_id: str, *, analysis_id: str = "") -> Session:
        session = self._sessions.get(session_id)
        if session is None:
            session = Session(session_id=session_id, analysis_id=analysis_id)
            if len(self._sessions) >= self._limit:
                self._sessions.pop(next(iter(self._sessions)))
            self._sessions[session_id] = session
        return session

    def drop(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)

    def __len__(self) -> int:
        return len(self._sessions)


STORE = SessionStore()
