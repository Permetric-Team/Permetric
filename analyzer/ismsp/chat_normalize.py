"""질의·문서 정규화 — 순수 함수, 결정론(ADR D-28 v5 §L-1, §4.4).

역할:
  - norm_key      표기 변형 흡수. ``ISMS-P`` == ``ismsp`` == ``isms p``
  - extract_ids   ID 패턴 선추출. 정규화가 정보를 파괴하기 전에 수행
  - charset_of    자모·이모지 등 문자 구성 태깅
  - char_bigrams  한국어 형태 변화에 강한 검색 단위

설계 근거:
  - v1 검색기는 부분문자열 매칭이라 ``ismsp``(4점)보다 정확한 ``isms-p``(0점)가
    낮은 점수를 받았다. norm_key가 양쪽을 같은 키로 만들어 이 역전을 제거한다.
  - v1 토크나이저의 문자군에 ``.``이 없어 ``"2.5.5"``가 ``['2','5','5']``로 쪼개진 뒤
    전부 1글자라 폐기됐다. extract_ids를 norm_key보다 **먼저** 호출해 방지한다.
  - norm_key는 완성형 한글·영숫자만 남기므로 자모(ㅋㅋ)·이모지·CJK가 빈 문자열이
    된다. 정보 소실 전에 charset_of로 태깅한다.

불변식:
  - 네트워크·random·현재시각 미사용. 같은 입력 → 같은 출력.
"""
from __future__ import annotations

import re
import unicodedata

#: norm_key가 보존하는 문자 집합(완성형 한글 + 영숫자).
_KEEP = re.compile(r"[^0-9a-z가-힣]")

#: 문자 구성 판정 — norm_key 이전에 적용해야 한다.
_RE_SYLLABLE = re.compile(r"[가-힣]")
_RE_JAMO = re.compile(r"[ㄱ-ㆎ]")          # ㄱ-ㅎ, ㅏ-ㅣ (호환 자모)
_RE_LATIN = re.compile(r"[A-Za-z]")
_RE_CJK_OTHER = re.compile(r"[぀-ヿ一-鿿]")  # 히라가나·가타카나·한자
_RE_EMOJI = re.compile(
    "[\U0001F300-\U0001FAFF☀-➿️←-⇿]"
)
_RE_DIGIT_ONLY = re.compile(r"\A[\d\s]+\Z")
_RE_SYMBOL_ONLY = re.compile(r"\A[^\w\s]+\Z")

#: ID 패턴 — norm_key 이전에 추출한다(마침표·하이픈이 살아 있을 때).
_ID_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # ISMS-P 통제: 2.5.5 / 2.10.2 / 3.3.1
    # \b 를 쓰면 "2.10.2는?" 처럼 한글 조사가 붙었을 때 경계가 성립하지 않아
    # "2.10" 으로 잘린다. 숫자·마침표만 배제하는 전후방 탐색을 쓴다.
    ("controlId", re.compile(r"(?<![\d.])\d\.\d{1,2}(?:\.\d{1,2})?(?![\d.])")),
    # 규칙 ID: ADMIN-WILDCARD / PRIVESC-PASSROLE / D27-USAGE
    ("ruleId", re.compile(
        r"(?<![A-Za-z0-9])[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+(?![A-Za-z0-9])")),
    # finding ID: ADMIN-WILDCARD-0b505244 / T-001
    #
    # 위 controlId 와 **같은 이유로** `\b` 를 쓰지 않는다. 한글은 단어
    # 문자라서 "TRUST-PUBLIC-34dd82dc에" 처럼 조사가 붙으면 경계가 성립하지
    # 않고, ID 가 통째로 인식되지 않는다. 실제로 후속 질문("그 위협 설명해")이
    # ID 로 치환된 뒤 그 ID 를 못 읽어 검색으로 새어나갔다.
    ("findingId", re.compile(
        r"(?<![A-Za-z0-9])[A-Z][A-Z0-9-]+-[0-9a-f]{6,}(?![0-9a-fA-F])"
        r"|(?<![A-Za-z0-9])T-\d+(?!\d)")),
    # AWS 액션: s3:GetObject / iam:* / sts:AssumeRole
    ("action", re.compile(r"\b[a-z][a-z0-9-]*:[A-Za-z*][A-Za-z0-9*]*\b")),
    # ARN
    ("arn", re.compile(r"\barn:aws:[^\s\"']+")),
)


def norm_key(text: str) -> str:
    """색인과 질의 양쪽에 동일 적용하는 정규화 키.

    NFKC 정규화 → 소문자 → 완성형 한글·영숫자 외 제거.
    하이픈·공백·마침표·언더스코어가 사라지므로 표기 변형이 하나로 모인다.

    >>> norm_key("ISMS-P")
    'ismsp'
    >>> norm_key("isms p") == norm_key("ismsp") == norm_key("ISMS-P")
    True
    """
    if not text:
        return ""
    folded = unicodedata.normalize("NFKC", text).lower()
    return _KEEP.sub("", folded)


def charset_of(text: str) -> frozenset[str]:
    """문자 구성 태그. **norm_key 이전에** 호출해야 한다.

    norm_key는 자모·이모지·기호·비한글 CJK를 모두 제거하므로,
    정규화 후에는 ``"ㅋㅋㅋ"``와 ``""``를 구분할 수 없다.

    >>> "hangul_jamo" in charset_of("ㅋㅋㅋ")
    True
    >>> charset_of("😀") == frozenset({"emoji"})
    True
    """
    if not text:
        return frozenset()

    tags: set[str] = set()
    if _RE_SYLLABLE.search(text):
        tags.add("hangul_syllable")
    if _RE_JAMO.search(text):
        tags.add("hangul_jamo")
    if _RE_LATIN.search(text):
        tags.add("latin")
    if _RE_CJK_OTHER.search(text):
        tags.add("cjk_other")
    if _RE_EMOJI.search(text):
        tags.add("emoji")

    stripped = text.strip()
    if stripped and _RE_DIGIT_ONLY.match(stripped):
        tags.add("digit_only")
    if stripped and _RE_SYMBOL_ONLY.match(stripped):
        tags.add("symbol_only")

    return frozenset(tags)


def extract_ids(text: str) -> dict[str, tuple[str, ...]]:
    """질의에서 식별자를 추출한다. **norm_key 이전에** 호출한다.

    반환된 슬롯이 비어 있지 않으면 유사도 검색 대신 직접 조회로 라우팅할 수 있다.

    >>> extract_ids("2.5.5 알려줘")["controlId"]
    ('2.5.5',)
    >>> extract_ids("PRIVESC-PASSROLE 설명")["ruleId"]
    ('PRIVESC-PASSROLE',)
    """
    out: dict[str, tuple[str, ...]] = {}
    if not text:
        return out

    for slot, pattern in _ID_PATTERNS:
        seen: list[str] = []
        for match in pattern.findall(text):
            value = match if isinstance(match, str) else match[0]
            if value and value not in seen:
                seen.append(value)
        if seen:
            out[slot] = tuple(seen)

    # findingId가 잡혔다면 그 접두사가 ruleId로도 중복 포착된다. 중복은 무해하나
    # 정확 일치 가중이 이중 계산되지 않도록 findingId에 포함된 ruleId는 제거한다.
    if "findingId" in out and "ruleId" in out:
        finding_blob = " ".join(out["findingId"])
        kept = tuple(r for r in out["ruleId"] if r not in finding_blob)
        if kept:
            out["ruleId"] = kept
        else:
            del out["ruleId"]

    return out


def char_bigrams(text: str, *, already_normalized: bool = False) -> tuple[str, ...]:
    """정규화 문자열의 bigram. 검색의 기본 단위.

    형태소 분석기 없이 조사·어미 변화를 흡수한다.
    ``"공개돼"`` → ``('공개', '개돼')`` 는 색인의 ``"공개"`` → ``('공개',)`` 와 겹친다.
    길이 1이면 그 문자 자체를 단일 gram으로 쓴다(``"s3"``, ``"1"`` 등 손실 방지).
    """
    key = text if already_normalized else norm_key(text)
    if not key:
        return ()
    if len(key) == 1:
        return (key,)
    return tuple(key[i : i + 2] for i in range(len(key) - 1))


def is_effectively_empty(text: str) -> bool:
    """정규화 후 검색 가능한 내용이 남지 않는 입력인가.

    ``"ㅋㅋㅋ"``, ``"😀"``, ``"???"``, ``"   "`` 등이 여기 해당한다.
    True여도 **차단하지 않는다** — 응답 사다리 L6(기본 보장 응답)로 보낸다.
    """
    return not norm_key(text)
