"""하이브리드 검색기 회귀 테스트(ADR D-28 v5 §3).

이 파일의 대부분은 **v1에서 실제로 0건이던 질의**다. 회귀하면 즉시 잡힌다.
v1의 실패 근거는 각 테스트 docstring에 실측값으로 남겨 둔다.
"""
from __future__ import annotations

import json
import os

import pytest

from analyzer.ismsp.chat_index import build_corpus, build_static_docs
from analyzer.ismsp.chat_normalize import (
    char_bigrams,
    charset_of,
    extract_ids,
    is_effectively_empty,
    norm_key,
)
from analyzer.ismsp.chat_retrieve import build_retriever, search_findings

_REPORT = os.path.join(
    os.path.dirname(__file__), "..", "..", "reports", "repo10-iam-chain.json"
)


@pytest.fixture(scope="module")
def analysis() -> dict:
    with open(os.path.abspath(_REPORT), encoding="utf-8") as handle:
        return json.load(handle)


@pytest.fixture(scope="module")
def retriever(analysis: dict):
    return build_retriever(analysis)


def _ids(retriever, query: str, limit: int = 5) -> list[str]:
    return [h.doc_id for h in retriever.search(query, limit=limit)]


# ─────────────────────────────────────────────────────────────
# 정규화
# ─────────────────────────────────────────────────────────────


def test_norm_key_collapses_notation():
    """v1: `ismsp`는 `isms-p`의 부분문자열이 아니라 하이픈 하나에 검색이 무너졌다."""
    assert norm_key("ISMS-P") == norm_key("ismsp") == norm_key("isms p") == "ismsp"
    assert norm_key("ISMS_P") == "ismsp"


def test_extract_ids_survives_dots():
    """v1: 토크나이저 문자군에 '.'이 없어 "2.5.5" → ['2','5','5'] → 전부 폐기."""
    assert extract_ids("2.5.5 알려줘")["controlId"] == ("2.5.5",)
    assert extract_ids("2.10.2는?")["controlId"] == ("2.10.2",)
    assert extract_ids("PRIVESC-PASSROLE 설명")["ruleId"] == ("PRIVESC-PASSROLE",)
    assert extract_ids("s3:GetObject 권한")["action"] == ("s3:GetObject",)


def test_charset_detected_before_normalization():
    """norm_key는 자모·이모지를 지우므로 그 이전에 태깅해야 한다."""
    assert "hangul_jamo" in charset_of("ㅋㅋㅋ")
    assert "emoji" in charset_of("😀")
    assert "cjk_other" in charset_of("これは何")
    # 정규화 후에는 전부 빈 문자열이라 구분 불가 — 그래서 선행 태깅이 필요하다.
    assert norm_key("ㅋㅋㅋ") == norm_key("😀") == ""


def test_char_bigrams_absorb_inflection():
    """조사·어미가 붙어도 겹치는 gram이 남는다."""
    assert set(char_bigrams("공개돼")) & set(char_bigrams("공개"))
    assert char_bigrams("s3") == ("s3",)
    assert char_bigrams("") == ()


def test_effectively_empty_is_not_an_error():
    """빈 입력·자모·이모지는 차단 대상이 아니라 응답 사다리 L6 대상이다."""
    for text in ("", "   ", "ㅋㅋㅋ", "😀", "???"):
        assert is_effectively_empty(text)
    assert not is_effectively_empty("2.5.5")


# ─────────────────────────────────────────────────────────────
# 코퍼스
# ─────────────────────────────────────────────────────────────


def test_static_kb_is_indexed():
    """v1이 검색 대상에서 빼놓았던 정적 지식베이스가 코퍼스에 들어온다."""
    sources = {d.source for d in build_static_docs()}
    assert {"ismsp-kb", "controls-101", "rule-kb"} <= sources


def test_corpus_covers_all_101_controls():
    """매핑되지 않은 통제도 '이름은 안다' — 범위 질문에 답하기 위해 필요하다."""
    ids = {d.ref_id for d in build_static_docs() if d.source == "controls-101"}
    assert len(ids) == 101
    assert "2.9.4" in ids           # yaml에 매핑되지 않은 항목


def test_corpus_includes_analysis(analysis: dict):
    sources = {d.source for d in build_corpus(analysis)}
    assert "threats" in sources


# ─────────────────────────────────────────────────────────────
# 검색 — v1 실패 질의 회귀
# ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "query",
    ["ismsp가 뭐야", "ISMS-P가 뭐야", "isms-p 뭐야", "인증기준이 뭔데"],
)
def test_framework_definition(retriever, query: str):
    """v1 실측: `ismsp`=4점, `isms-p`=0점 (임계값 8) → 둘 다 0건."""
    assert "ismsp-kb:framework" in _ids(retriever, query)


@pytest.mark.parametrize("query", ["2.5.5 알려줘", "2.5.5", "2.5.5는 뭐하는 항목이야"])
def test_control_id_lookup(retriever, query: str):
    """v1 실측: 토큰 0개 → 임계값 999 → 항상 0건."""
    assert "ismsp-kb:2.5.5" in _ids(retriever, query)


def test_unmapped_control_still_found(retriever):
    assert "controls-101:2.9.4" in _ids(retriever, "2.9.4 알려줘")


@pytest.mark.parametrize(
    "query, expected",
    [
        ("패스롤이 뭐야", "rule-kb:PRIVESC-PASSROLE"),
        ("어드민 권한", "rule-kb:ADMIN-WILDCARD"),
        ("버킷공개 문제", "rule-kb:S3-PUBLIC"),
        ("롤체이닝", "rule-kb:REACH-ASSUME-ADMIN"),
    ],
)
def test_alias_resolution(retriever, query: str, expected: str):
    """별칭 사전은 **유한 엔티티**만 담으므로 유지보수가 수렴한다(STOPWORDS와 다름)."""
    assert expected in _ids(retriever, query)


def test_particle_does_not_break_exact_match(retriever):
    """조사가 붙어도 정확 일치가 유지된다 — bigram만으로는 부족한 지점."""
    assert _ids(retriever, "패스롤") and _ids(retriever, "패스롤이 뭐야")
    assert _ids(retriever, "ismsp") and _ids(retriever, "ismsp가 뭐야")


@pytest.mark.parametrize(
    "query",
    ["권한 설정 문제 있어?", "나한테 결과 보고해", "분석 결과 알려줘", "가장 위험한 게 뭐야"],
)
def test_no_hard_threshold_kills_query(retriever, query: str):
    """v1: WEAK 토큰만 남거나 STOPWORDS로 전멸 → 임계값 999 → 항상 0건.

    v5는 문턱값을 두지 않는다. 정밀도는 상위 계층(리랭킹·검증 게이트)이 담당한다.
    """
    assert _ids(retriever, query)


def test_finding_is_reachable(retriever):
    hits = _ids(retriever, "관리자 권한 과도하게 준 거 있나", limit=10)
    assert any(h.startswith("finding:") for h in hits)


# ─────────────────────────────────────────────────────────────
# 견고성 — 무너지지 않는가
# ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("query", ["", "   ", "ㅋㅋㅋ", "😀", "???", "ㅁㄴㅇㄹ", "안녕", "a"])
def test_odd_input_returns_without_raising(retriever, query: str):
    """0건이어도 실패가 아니다. 응답 사다리 L6가 받는다(ADR §5.1)."""
    assert isinstance(retriever.search(query), list)


def test_determinism(retriever):
    """같은 코퍼스 + 같은 질의 → 같은 순위. 프로젝트 결정론 규칙."""
    for query in ("관리자 권한", "2.5.5", "s3 공개"):
        assert _ids(retriever, query, 10) == _ids(retriever, query, 10)


# ─────────────────────────────────────────────────────────────
# 도구 규약
# ─────────────────────────────────────────────────────────────


def test_search_tool_is_not_exhaustive(retriever):
    """top-k 검색은 **부재의 근거가 될 수 없다**(게이트 G6).

    "S3 위반 없습니다"라고 말하려면 aggregate 같은 전수 조사 도구가 필요하다.
    검색이 못 찾은 것과 실제로 없는 것은 다르다.
    """
    result = search_findings(retriever, "s3 공개")
    assert result["exhaustive"] is False
    assert "searchedWith" in result
    assert result["totalMatched"] == len(result["items"])


def test_hit_carries_citable_id(retriever):
    """docId가 그대로 인용 식별자가 된다 — 검증 게이트 G0/G1의 대조 대상."""
    hits = retriever.search("2.5.5", limit=1)
    assert hits and hits[0].doc_id.startswith("ismsp-kb:")
    assert hits[0].matched_by
