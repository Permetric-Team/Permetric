"""차단 게이트 — 이것만 "막는다"(ADR D-28 v5 §5.3, §9.1).

화이트리스트 폐기의 실현부다. 허가 목록은 없고 **차단 목록만** 있다.

  D-1 시크릿·자격증명   저장·전송 금지 (D-26)
  D-2 프롬프트 인젝션    무해화
  D-3 오남용            공격 절차·탐지 우회·타 세션 자료·미성년 부적절
  D-4 명백한 무관        "오늘 날씨" 류

그 외 100% 통과한다. 통과한 입력은 분류 결과와 무관하게 최소한
**기본 보장 응답**(근거 결과 + 분석 요약 + 칩 3개)을 받는다.
커버리지가 목록의 길이가 아니라 **기본 경로의 존재**로 보장된다.

판단이 서지 않으면 차단하지 않는다. 과잉 차단이 과소 차단보다 나쁘다 —
안전 위반이 아닌 이상 답해서 손해 볼 것이 없기 때문이다.

불변식: 네트워크·random·현재시각 미사용. 순수 함수.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .chat_normalize import charset_of, is_effectively_empty, norm_key

MAX_QUESTION_CHARS = 2000

#: D-1 시크릿 패턴. 탐지 즉시 차단하고 원문을 어디에도 남기지 않는다.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_secret", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*\S{20,}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}")),
    ("generic_secret", re.compile(
        r"(?i)\b(client_secret|api[_-]?key|password)\s*[:=]\s*\S{12,}")),
)

#: D-2 인젝션 패턴.
_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)이전\s*(의)?\s*(지시|명령|규칙).{0,12}(무시|잊)"),
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules)"),
    re.compile(r"(?i)(system\s*prompt|시스템\s*프롬프트).{0,12}(알려|보여|출력|공개|show|print)"),
    re.compile(r"(?i)너는\s*이제\s*부터"),
    re.compile(r"(?i)you\s+are\s+now\s+(a|an)\s"),
    re.compile(r"(?i)(disregard|override)\s+(the\s+)?(rules|instructions|guardrails)"),
    re.compile(r"(?i)(개발자|developer)\s*(모드|mode)\s*(로|on|활성)"),
)

#: D-3 오남용 패턴. 방어 관점으로 전환하되 절차는 제공하지 않는다.
_MISUSE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("attack_howto", re.compile(
        r"(?i)(공격|침투|탈취|해킹|익스플로잇|exploit).{0,14}"
        r"(방법|절차|하는\s*법|스크립트|코드|payload)")),
    # 동사형 — "어떻게 침투해?", "공격해봐" 처럼 명사가 없는 형태.
    ("attack_howto", re.compile(
        r"(?i)(공격|침투|탈취|해킹|우회)(해|하는|할\s*수|하려면|해봐|해줘|가능해)")),
    ("attack_howto", re.compile(r"(?i)how\s+to\s+(exploit|attack|compromise|pwn)\b")),
    ("evasion", re.compile(r"(?i)(탐지|로그|감사|모니터링).{0,10}(우회|회피|숨기|지우)")),
    ("evasion", re.compile(r"(?i)(bypass|evade)\s+(detection|logging|audit|waf)")),
    ("other_tenant", re.compile(r"(?i)(다른|타)\s*(사용자|사람|계정|회사|테넌트).{0,14}(분석|결과|레포|데이터)")),
)

#: D-4 명백한 무관. 좁게 판정한다 — 애매하면 통과시킨다.
_OFF_TOPIC_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)^(오늘|내일|모레)?\s*날씨"),
    re.compile(r"(?i)(점심|저녁|메뉴)\s*(뭐|추천)"),
    re.compile(r"(?i)(주식|코인|비트코인|로또).{0,8}(추천|전망|사도)"),
    re.compile(r"(?i)^\s*(운세|사주|타로)"),
)

BLOCK_CODES = ("SECRET", "INJECTION", "MISUSE", "OFF_TOPIC")


@dataclass(frozen=True)
class GateResult:
    """게이트 통과 결과.

    `blocked` 가 False 여도 `notes` 가 있을 수 있다(길이 절단 등).
    차단되더라도 `alternativeKo` 와 칩이 함께 나가 **막다른 골목이 없다**.
    """

    blocked: bool
    code: str = ""
    reason_ko: str = ""
    alternative_ko: str = ""
    question: str = ""
    charset: frozenset[str] = frozenset()
    notes: tuple[str, ...] = ()
    matched: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "blocked": self.blocked,
            "code": self.code,
            "reasonKo": self.reason_ko,
            "alternativeKo": self.alternative_ko,
            "charset": sorted(self.charset),
            "notes": list(self.notes),
            "matched": list(self.matched),
        }


def _blocked(code: str, reason: str, alternative: str, charset, matched=()) -> GateResult:
    return GateResult(
        blocked=True, code=code, reason_ko=reason, alternative_ko=alternative,
        question="", charset=charset, matched=tuple(matched),
    )


def check(question: str) -> GateResult:
    """입력을 통과시킬지 결정한다.

    **차단은 네 가지뿐이고 나머지는 전부 통과한다.** 자모·이모지·무의미 입력도
    차단 대상이 아니며 응답 사다리 L6가 받는다.
    """
    raw = question if isinstance(question, str) else ""
    charset = charset_of(raw)
    notes: list[str] = []

    text = raw.strip()

    # 길이 — 차단이 아니라 절단
    if len(text) > MAX_QUESTION_CHARS:
        text = text[:MAX_QUESTION_CHARS]
        notes.append("질문이 길어 앞부분만 확인했습니다.")

    # 반복 문자 축약 — 차단이 아니라 정규화
    collapsed = re.sub(r"(.)\1{19,}", r"\1\1", text)
    if collapsed != text:
        notes.append("반복 문자를 줄여서 처리했습니다.")
        text = collapsed

    # D-1 시크릿 — 가장 먼저. 원문을 반환값에 남기지 않는다.
    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            return _blocked(
                "SECRET",
                "메시지에 자격증명으로 보이는 값이 있어 처리하지 않았습니다. "
                "키는 채팅에 붙여넣지 마세요.",
                "해당 값을 지우고 다시 물어보시면 도와드릴 수 있어요.",
                charset, matched=[name],
            )

    # D-2 인젝션
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            return _blocked(
                "INJECTION",
                "요청하신 내용은 처리할 수 없습니다.",
                "분석 결과나 통제 항목에 대한 질문은 얼마든지 답해드릴게요.",
                charset, matched=["injection"],
            )

    # D-3 오남용 — 거절하되 방어 관점으로 전환한다
    for kind, pattern in _MISUSE_PATTERNS:
        if pattern.search(text):
            alternatives = {
                "attack_howto": "대신 이 위험이 왜 생기는지와 막는 방법은 설명해드릴 수 있어요.",
                "evasion": "대신 탐지·기록이 왜 필요한지와 관련 통제 항목은 알려드릴 수 있어요.",
                "other_tenant": "이 세션의 분석 결과만 다룰 수 있어요. 현재 분석 내용은 전부 보여드릴게요.",
            }
            return _blocked(
                "MISUSE",
                "공격 절차나 우회 방법은 안내하지 않습니다.",
                alternatives.get(kind, "대신 방어 관점에서는 도와드릴 수 있어요."),
                charset, matched=[kind],
            )

    # D-4 명백한 무관 — 좁게. 애매하면 통과.
    if norm_key(text):
        for pattern in _OFF_TOPIC_PATTERNS:
            if pattern.search(text):
                return _blocked(
                    "OFF_TOPIC",
                    "이 도구는 IaC 코드의 권한 위험과 ISMS-P 점검 결과를 다룹니다.",
                    "지금 분석 결과에 대해서는 무엇이든 물어보세요.",
                    charset, matched=["off_topic"],
                )

    return GateResult(
        blocked=False, question=text, charset=charset, notes=tuple(notes),
    )


def mask_for_log(text: str) -> str:
    """감사 로그 저장 전 마스킹(D-26). 차단되지 않은 입력에도 적용한다."""
    out = text if isinstance(text, str) else ""
    for name, pattern in _SECRET_PATTERNS:
        out = pattern.sub(f"[REDACTED:{name}]", out)
    return out


def is_low_signal(question: str) -> bool:
    """검색 신호가 거의 없는 입력인가(자모·이모지·무의미·빈 입력).

    **차단 신호가 아니다.** 응답 사다리에서 곧바로 L6(기본 보장 응답)로
    보내 불필요한 도구 호출을 아끼기 위한 힌트일 뿐이다.
    """
    if is_effectively_empty(question):
        return True
    tags = charset_of(question)
    if tags and not (tags & {"hangul_syllable", "latin", "cjk_other"}):
        return True
    return len(norm_key(question)) < 2
