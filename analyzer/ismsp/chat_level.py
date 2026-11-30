"""읽기 수준 적응(ADR D-28 v5 §11.2).

세 단계:
  EASY    비전문가·학생 — 전문용어 즉시 풀이, 짧은 문장
  NORMAL  개발자 (기본)
  EXPERT  심사원·보안담당 — 통제 ID·법규·ARN 원문 노출

**불변식(G-8): 레벨은 `text` 만 바꾼다.**
`canonicalText`·`evidenceIds`·게이트 판정은 레벨과 무관하게 동일하다.
쉬운 답변이 덜 정확한 답변이 되어서는 안 된다.

이 성질이 중요한 이유:
  쉬운 말로 바꾸면 `arn:aws:s3:::app-logs` 같은 엔티티가 "그 로그 저장하는 곳"이
  되어 G2 대조를 통과할 수 없다. 그래서 **검증은 canonicalText 로, 표시는 text 로**
  분리했고, 이 모듈은 표시 쪽만 건드린다.

추정이 틀려도 사용자가 1클릭으로 교정할 수 있어야 하므로, 추정 근거를 함께
반환한다.

불변식: 네트워크·random·현재시각 미사용. 순수 함수.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .chat_explain import load_glossary

LEVELS = ("EASY", "NORMAL", "EXPERT")
DEFAULT_LEVEL = "NORMAL"

#: EASY 에서 문장이 넘지 말아야 할 어절 수.
EASY_MAX_WORDS = 20

#: 전문용어 밀도 추정용. 이 표현이 질문에 있으면 사용자가 도메인을 안다는 신호.
_EXPERT_MARKERS = (
    "tierbasis", "chokepoint", "blastradius", "coveragelevel", "removalpriority",
    "arn", "passrole", "assumerole", "boundary", "statement", "principal",
    "privesc", "wildcard", "iam", "sts", "confirmed", "potential",
    "reference_only", "insufficient_evidence", "심사", "증적", "별표", "감사",
)
#: 반대로 배경지식이 없다는 신호.
_EASY_MARKERS = (
    "뭔데", "뭐야", "뭐임", "쉽게", "쉬운말", "초등", "모르겠", "어려워",
    "무슨말", "무슨 말", "설명해줘", "알려줘요", "이해가", "처음",
)

#: EASY 에서 풀어 쓰는 표현. glossary 의 easyKo 로 대체되지 않는 잔여 어휘만.
_EASY_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    ("최소 권한 원칙", "필요한 것만 주는 원칙"),
    ("권한 상승", "더 센 권한을 가져가는 것"),
    ("와일드카드", "전부 허용 표시(*)"),
    ("자동 점검", "컴퓨터가 자동으로 확인하는 것"),
    ("판정", "결정"),
    ("증적", "증거 자료"),
    ("통제항목", "점검 항목"),
    ("미사용 권한", "받아놓고 안 쓰는 권한"),
    ("차단 지점", "여기만 막으면 여러 길이 막히는 곳"),
    ("영향 범위", "문제가 퍼질 수 있는 범위"),
)

#: EXPERT 에서 굳이 풀지 않는다 — 원문 유지가 낫다.
_TERM_PATTERN = re.compile(
    r"\b(tier|coverageLevel|chokepoint|chokePointLeverage|blastRadius|"
    r"removalPriority|explanationSource|decision_trace|reason_potential|"
    r"CONFIRMED|POTENTIAL|SATISFIED|NEEDS_REVIEW|INSUFFICIENT_EVIDENCE|"
    r"FULL|PARTIAL|REFERENCE_ONLY)\b"
)


@dataclass(frozen=True)
class LevelGuess:
    level: str
    reason_ko: str
    signals: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {"level": self.level, "reasonKo": self.reason_ko,
                "signals": list(self.signals)}


def normalize_level(value: Any) -> str:
    text = str(value or "").strip().upper()
    return text if text in LEVELS else DEFAULT_LEVEL


def estimate(question: str, *, current: str | None = None) -> LevelGuess:
    """질문에서 읽기 수준을 추정한다.

    사용자가 명시적으로 고른 레벨(`current`)이 있으면 **그것이 이긴다.**
    추정은 어디까지나 초기값이며, 화면의 `더 쉽게`/`더 자세히` 가 최종 권한이다.
    """
    if current in LEVELS:
        return LevelGuess(current, "사용자가 선택한 레벨입니다.", ("explicit",))

    text = (question or "").strip()
    lowered = text.lower()

    easy_hits = [m for m in _EASY_MARKERS if m in text]
    expert_hits = [m for m in _EXPERT_MARKERS if m in lowered]

    if easy_hits and not expert_hits:
        return LevelGuess("EASY", "쉬운 설명을 요청하는 표현이 있습니다.",
                          tuple(easy_hits[:3]))
    if len(expert_hits) >= 2:
        return LevelGuess("EXPERT", "전문 용어가 여러 개 사용되었습니다.",
                          tuple(expert_hits[:3]))
    if expert_hits:
        return LevelGuess("NORMAL", "전문 용어가 일부 사용되었습니다.",
                          tuple(expert_hits[:3]))
    if len(text) <= 8 and text.endswith(("뭐야", "뭔데", "뭐임")):
        return LevelGuess("EASY", "짧은 정의형 질문입니다.", ("short_definition",))
    return LevelGuess(DEFAULT_LEVEL, "기본값입니다.", ())


# ─────────────────────────────────────────────────────────────
# 변환
# ─────────────────────────────────────────────────────────────


def _easy_term_map() -> dict[str, str]:
    """glossary 의 easyKo 를 용어 → 쉬운 설명 표로 만든다."""
    table: dict[str, str] = {}
    for name, entry in (load_glossary() or {}).items():
        easy = str((entry or {}).get("easyKo") or "").strip()
        if easy:
            table[name] = easy
        for value in (entry or {}).get("values") or []:
            meaning = str(value.get("meaningKo") or "").strip()
            if meaning:
                table.setdefault(str(value.get("value")), meaning)
    return table


def _shorten(text: str, max_words: int = EASY_MAX_WORDS) -> str:
    """EASY 는 문장을 짧게. 어절 수를 넘으면 문장 단위로 자른다."""
    sentences = re.split(r"(?<=[.!?。])\s+", text)
    out: list[str] = []
    for sentence in sentences:
        if not sentence.strip():
            continue
        if len(sentence.split()) > max_words:
            words = sentence.split()
            sentence = " ".join(words[:max_words]).rstrip(",·") + "."
        out.append(sentence)
        if len(" ".join(out).split()) >= max_words:
            break
    return " ".join(out).strip() or text


def apply_level(text: str, level: str, *, terms: dict[str, str] | None = None) -> str:
    """표시용 문장에만 레벨을 적용한다. **canonicalText 는 절대 건드리지 않는다.**"""
    level = normalize_level(level)
    body = (text or "").strip()
    if not body or level == "NORMAL":
        return body

    if level == "EXPERT":
        # 원문 유지. 축약·의역을 하지 않는다.
        return body

    table = terms if terms is not None else _easy_term_map()
    for term, easy in table.items():
        if term in body:
            body = body.replace(term, f"{term}({easy.rstrip('.')})", 1)
    for phrase, easy in _EASY_REPLACEMENTS:
        body = body.replace(phrase, easy)
    return _shorten(body)


def annotate_terms(text: str) -> list[dict[str, str]]:
    """답변에 등장한 전문용어와 그 정의 — 화면 툴팁용.

    사용자가 모르는 단어를 만나도 대화가 끊기지 않게 한다.
    """
    glossary = load_glossary() or {}
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in _TERM_PATTERN.findall(text or ""):
        if match in seen:
            continue
        seen.add(match)
        entry = glossary.get(match)
        if entry is None:
            for name, candidate in glossary.items():
                if any(str(v.get("value")) == match for v in (candidate or {}).get("values") or []):
                    entry = candidate
                    break
        if entry:
            out.append({
                "term": match,
                "nameKo": str(entry.get("nameKo") or ""),
                "definitionKo": str(entry.get("definitionKo") or "").strip(),
                "easyKo": str(entry.get("easyKo") or "").strip(),
            })
    return out


def apply_to_claims(claims: list[dict[str, Any]], level: str) -> list[dict[str, Any]]:
    """응답의 표시 문장에 레벨을 적용한다.

    `canonicalText`·`evidenceIds`·`kind` 는 그대로 둔다 — 검증 결과가
    레벨에 따라 달라지면 안 되기 때문이다(G-8).
    """
    level = normalize_level(level)
    if level == "NORMAL":
        return [dict(c) for c in claims]

    terms = _easy_term_map() if level == "EASY" else {}
    out: list[dict[str, Any]] = []
    for claim in claims:
        item = dict(claim)
        item["text"] = apply_level(str(claim.get("text") or ""), level, terms=terms)
        item["level"] = level
        out.append(item)
    return out
