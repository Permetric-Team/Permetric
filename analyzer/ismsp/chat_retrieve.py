"""하이브리드 검색 — BM25 + 정확 ID 일치 + RRF(ADR D-28 v5 §3).

v1 검색기(`chat_rag.py`, 제거됨)를 대체한다. v1과의 차이:

  v1                                  v5
  ─────────────────────────────────   ─────────────────────────────────
  부분문자열 매칭                      char-bigram BM25
  STOPWORDS·WEAK_KEYWORDS 수기 관리    IDF 자동 계산
  문턱값 8 / 999 (엄격)                문턱값 없음 (관대)
  토크나이저에 '.' 없음 → ID 검색 불가  ID 패턴 선추출 → 정확 일치 최상위
  정적 KB 미색인                       ismsp-kb·controls-101·rule-kb 포함

문턱값을 없앤 근거(ADR §1.2):
  재현율을 우선하고 정밀도는 상위 계층(리랭킹·검증 게이트 G0~G9)이 담당한다.
  무관한 후보가 섞여도 그것을 인용한 문장은 검증을 통과해야만 사용자에게
  도달하므로, 관대한 검색이 안전성을 해치지 않는다.

불변식:
  - 네트워크·random·현재시각 미사용. 같은 코퍼스 + 같은 질의 → 같은 순위.
  - 새로운 보안 판정을 만들지 않는다. 기존 판정을 읽기만 한다.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

import yaml

from .chat_bm25 import Bm25Index, rrf
from .chat_index import Doc, build_corpus, id_lookup
from .chat_normalize import extract_ids, is_effectively_empty, norm_key

#: 생성 계층에 넘기는 기본 후보 수. v1의 6보다 넉넉하다(관대한 검색).
DEFAULT_LIMIT = 20

#: 정확 ID 일치가 BM25보다 강한 신호이므로 RRF 융합 시 앞 순위에 놓는다.
_EXACT_RANK_BOOST = 3

#: 어절 분해 — 정규화 이전이라 마침표·하이픈이 살아 있다.
_WORD = re.compile(r"[0-9A-Za-z가-힣:_.*-]+")

#: 조사 흡수 폭. "ismsp가" → "ismsp"(1자), "ismsp에서는" → "ismsp"(3자).
_PARTICLE_MAX = 3

#: 접두 매칭을 허용할 최소 ID 길이. 짧은 ID의 오작동을 막는다.
_PREFIX_MIN_LEN = 3

_ALIAS_PATH = os.path.join(os.path.dirname(__file__), "aliases.yaml")


def _load_aliases() -> dict[str, tuple[str, ...]]:
    """표면형 → 정식 ID 사전.

    v1의 STOPWORDS가 실패한 이유는 **무한한 일반 어휘**를 손으로 관리하려 했기
    때문이다. 반면 이 사전은 **유한한 엔티티**(통제 101개·규칙 8종·서비스)만
    담으므로 유지보수가 수렴한다. 파일이 없어도 동작한다.
    """
    try:
        with open(_ALIAS_PATH, encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError):
        return {}

    table: dict[str, tuple[str, ...]] = {}
    for canonical, surfaces in (raw.get("aliases") or {}).items():
        for surface in surfaces or []:
            key = norm_key(str(surface))
            if not key:
                continue
            existing = table.get(key, ())
            if str(canonical) not in existing:
                table[key] = (*existing, str(canonical))
    return table


@dataclass(frozen=True)
class Hit:
    """검색 결과 1건. `doc_id`가 그대로 인용 식별자가 된다."""

    doc_id: str
    source: str
    ref_id: str
    title: str
    score: float
    matched_by: tuple[str, ...]
    meta: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "docId": self.doc_id,
            "source": self.source,
            "id": self.ref_id,
            "title": self.title,
            "score": round(self.score, 6),
            "matchedBy": list(self.matched_by),
            "meta": self.meta,
        }


class Retriever:
    """코퍼스 1개에 대한 검색기. 분석 1건당 하나를 만들어 캐시한다."""

    def __init__(self, docs: list[Doc]) -> None:
        self._docs: dict[str, Doc] = {d.doc_id: d for d in docs}
        self._ids = id_lookup(docs)
        self._aliases = _load_aliases()
        # 접두 매칭 후보는 길이 내림차순으로 봐야 가장 긴 ID가 이긴다.
        self._id_keys_by_len = sorted(
            (k for k in self._ids if len(k) >= _PREFIX_MIN_LEN),
            key=lambda k: (-len(k), k),
        )
        self._bm25 = Bm25Index()
        for doc in docs:
            self._bm25.add(doc.doc_id, doc.search_text)
        self._bm25.build()

    # ── 조회 ────────────────────────────────────────────────────

    @property
    def size(self) -> int:
        return len(self._docs)

    def get(self, doc_id: str) -> Doc | None:
        return self._docs.get(doc_id)

    def by_ref(self, ref_id: str) -> list[Doc]:
        """정확 ID로 직접 조회. 유사도 검색을 거치지 않는다.

        v1에서 `"2.5.5 알려줘"`가 토큰 0개로 폐기되던 경로를 대체한다.
        """
        key = norm_key(ref_id)
        return [self._docs[d] for d in self._ids.get(key, []) if d in self._docs]

    def _resolve_term(self, term: str) -> list[str]:
        """어절 하나를 doc_id 목록으로 해소한다.

        세 단계로 시도한다.
          1) 정규화 완전 일치        "2.5.5" → "255"
          2) 별칭 사전               "패스롤" → "PRIVESC-PASSROLE"
          3) 조사 흡수(접두 일치)     "ismsp가" → "ismsp"

        3)이 필요한 이유: char-bigram은 조사 변화를 잘 흡수하지만, **정확 ID
        일치**는 완전 일치를 요구하므로 조사가 붙으면 실패한다. 실제로
        `"ismsp가 뭐야"`가 프레임워크 문서 대신 엉뚱한 통제로 가던 원인이었다.
        """
        key = norm_key(term)
        if not key:
            return []

        found: list[str] = []

        def _push(doc_ids: list[str]) -> None:
            for doc_id in doc_ids:
                if doc_id in self._docs and doc_id not in found:
                    found.append(doc_id)

        # 조사를 0~3자 떼어낸 후보를 긴 것부터 시도한다.
        candidates = [key]
        for cut in range(1, _PARTICLE_MAX + 1):
            if len(key) - cut >= _PREFIX_MIN_LEN:
                candidates.append(key[:-cut])

        for candidate in candidates:
            _push(self._ids.get(candidate, []))
            resolved_keys = {candidate}
            for canonical in self._aliases.get(candidate, ()):
                canonical_key = norm_key(canonical)
                resolved_keys.add(canonical_key)
                _push(self._ids.get(canonical_key, []))
            if found:
                # 그 식별자를 **가진** 문서(rule-kb:PRIVESC-PASSROLE)를
                # 그 식별자를 **언급하는** 문서(ismsp-kb:2.6.3)보다 앞에 둔다.
                return sorted(
                    found,
                    key=lambda d: (
                        norm_key(self._docs[d].ref_id) not in resolved_keys,
                        d,
                    ),
                )

        # 마지막 수단: 등록된 ID 중 가장 긴 접두 일치
        for id_key in self._id_keys_by_len:
            gap = len(key) - len(id_key)
            if 0 < gap <= _PARTICLE_MAX and key.startswith(id_key):
                _push(self._ids.get(id_key, []))
                break

        return found

    # ── 검색 ────────────────────────────────────────────────────

    def search(self, query: str, *, limit: int = DEFAULT_LIMIT) -> list[Hit]:
        """질의와 관련된 문서를 반환한다.

        문턱값을 두지 않으므로 빈 결과는 '정말 아무것도 안 걸렸을 때'만 나온다.
        그 경우에도 호출자는 응답 사다리 L3~L6로 진행해야 한다(ADR §5.1).
        """
        if is_effectively_empty(query):
            return []

        rankings: list[list[str]] = []
        matched: dict[str, set[str]] = {}

        # 1) 정확 ID 일치 — 가장 강한 신호
        exact_ids: list[str] = []

        def _add_exact(doc_ids: list[str], how: str) -> None:
            for doc_id in doc_ids:
                if doc_id not in exact_ids:
                    exact_ids.append(doc_id)
                matched.setdefault(doc_id, set()).add(how)

        # 1-a) 패턴으로 추출한 식별자(정규화가 마침표를 지우기 전에 잡은 것)
        for values in extract_ids(query).values():
            for value in values:
                _add_exact([d.doc_id for d in self.by_ref(value)], "exact_id")

        # 1-b) 질의 전체가 하나의 식별자인 경우("ismsp", "admin wildcard")
        _add_exact(self._ids.get(norm_key(query), []), "exact_id")

        # 1-c) 어절 단위 — 조사 흡수와 별칭이 여기서 동작한다
        for term in _WORD.findall(query):
            resolved = self._resolve_term(term)
            if resolved:
                key = norm_key(term)
                how = "alias" if key in self._aliases else "exact_id"
                _add_exact(resolved, how)

        if exact_ids:
            # RRF에서 상위 순위를 차지하도록 앞쪽에 패딩 없이 그대로 넣되,
            # 별도 랭킹으로 한 번 더 넣어 가중한다.
            rankings.append(exact_ids)
            for _ in range(_EXACT_RANK_BOOST - 1):
                rankings.append(exact_ids)

        # 2) char-bigram BM25
        bm25_hits = self._bm25.search(query, limit=max(limit * 3, 30))
        if bm25_hits:
            bm25_ids = [doc_id for doc_id, _ in bm25_hits]
            rankings.append(bm25_ids)
            for doc_id in bm25_ids:
                matched.setdefault(doc_id, set()).add("bm25")

        if not rankings:
            return []

        # 3) RRF 융합 — 점수 스케일이 다른 신호를 순위로 병합
        fused = rrf(rankings)
        ordered = sorted(fused.items(), key=lambda kv: (-kv[1], kv[0]))

        hits: list[Hit] = []
        for doc_id, score in ordered[:limit]:
            doc = self._docs.get(doc_id)
            if doc is None:
                continue
            hits.append(
                Hit(
                    doc_id=doc.doc_id,
                    source=doc.source,
                    ref_id=doc.ref_id,
                    title=doc.title,
                    score=score,
                    matched_by=tuple(sorted(matched.get(doc_id, set()))),
                    meta=doc.meta,
                )
            )
        return hits


def build_retriever(analysis: dict[str, Any] | None = None) -> Retriever:
    """정적 KB + 분석 결과로 검색기를 만든다.

    분석당 1회 호출해 캐시하고, 이후 턴은 캐시를 재사용한다
    (v1은 매 메시지마다 분석 전체를 재구성했다 — ADR §13).
    """
    return Retriever(build_corpus(analysis))


def search_findings(
    retriever: Retriever,
    query: str,
    *,
    limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    """도구 규약(ADR §3.4) 형태의 반환값.

    `exhaustive: False` — top-k 검색이므로 **부재의 근거로 쓸 수 없다**.
    "없습니다"라고 말하려면 aggregate 등 전수 조사 도구가 필요하다(게이트 G6).
    """
    hits = retriever.search(query, limit=limit)
    return {
        "items": [h.as_dict() for h in hits],
        "totalMatched": len(hits),
        "searchedWith": {"query": query, "normalized": norm_key(query)},
        "exhaustive": False,
    }
