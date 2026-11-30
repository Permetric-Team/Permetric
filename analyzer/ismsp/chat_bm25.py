"""char-bigram BM25 — 순수 파이썬, 결정론(ADR D-28 v5 §3.2).

왜 임베딩이 아니라 이것인가:
  - 코퍼스가 수백 아이템 규모다. 벡터 검색은 과잉이다.
  - 하이픈·띄어쓰기·조사·어미 변화를 형태소 분석기 없이 흡수한다.
  - IDF가 코퍼스에서 자동 계산되므로 v1의 STOPWORDS·WEAK_KEYWORDS가
    **불필요해진다**. 모든 문서가 보안 문서인 코퍼스에서 '보안'의 IDF는
    자연히 0에 수렴한다. 사람이 추측으로 관리하던 값을 데이터가 대체한다.
  - 네트워크 의존이 없어 폐쇄망에서 동작하고, 부동소수점 재현성도 보장된다.

불변식:
  - random·현재시각 미사용. 같은 코퍼스 + 같은 질의 → 같은 순위.
  - 동점은 doc_id 오름차순으로 안정 정렬한다.
"""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field

from .chat_normalize import char_bigrams

#: BM25 표준 파라미터. 짧은 문서가 많아 b는 기본값을 쓴다.
K1 = 1.2
B = 0.75


@dataclass
class Bm25Index:
    """문자 bigram 역색인.

    사용:
        index = Bm25Index()
        index.add("finding:T-001", "전체 관리자 권한 Action:* Resource:*")
        index.build()
        index.search("관리자 권한", limit=10)
    """

    _docs: dict[str, Counter[str]] = field(default_factory=dict)
    _lengths: dict[str, int] = field(default_factory=dict)
    _postings: dict[str, set[str]] = field(default_factory=dict)
    _idf: dict[str, float] = field(default_factory=dict)
    _avg_len: float = 0.0
    _built: bool = False

    # ── 색인 구축 ────────────────────────────────────────────────

    def add(self, doc_id: str, text: str) -> None:
        """문서를 색인에 넣는다. 같은 doc_id를 다시 넣으면 텍스트가 누적된다."""
        grams = char_bigrams(text)
        if not grams:
            # 검색 불가 문서도 존재는 기록한다(길이 0). 부재 판정과 무관.
            self._docs.setdefault(doc_id, Counter())
            self._lengths.setdefault(doc_id, 0)
            return

        bucket = self._docs.setdefault(doc_id, Counter())
        bucket.update(grams)
        self._lengths[doc_id] = sum(bucket.values())
        self._built = False

    def build(self) -> None:
        """IDF와 평균 문서 길이를 계산한다. add 이후 반드시 1회 호출."""
        self._postings.clear()
        for doc_id, bucket in self._docs.items():
            for gram in bucket:
                self._postings.setdefault(gram, set()).add(doc_id)

        total = len(self._docs)
        self._avg_len = (
            sum(self._lengths.values()) / total if total else 0.0
        )

        self._idf.clear()
        for gram, docs in self._postings.items():
            df = len(docs)
            # BM25 표준 IDF(음수 방지형).
            self._idf[gram] = math.log(1.0 + (total - df + 0.5) / (df + 0.5))

        self._built = True

    # ── 검색 ────────────────────────────────────────────────────

    def search(self, query: str, *, limit: int = 30) -> list[tuple[str, float]]:
        """질의와 관련된 문서를 점수 내림차순으로 반환한다.

        v1과 달리 **문턱값을 두지 않는다**. 재현율을 우선하고, 정밀도는
        상위 계층(리랭킹·검증 게이트)이 담당한다(ADR D-28 v5 §1.2).
        """
        if not self._built:
            self.build()

        grams = char_bigrams(query)
        if not grams or not self._docs:
            return []

        query_tf = Counter(grams)
        scores: dict[str, float] = {}

        for gram, qf in query_tf.items():
            docs = self._postings.get(gram)
            if not docs:
                continue
            idf = self._idf.get(gram, 0.0)
            if idf <= 0.0:
                continue
            for doc_id in docs:
                tf = self._docs[doc_id][gram]
                length = self._lengths[doc_id] or 1
                norm = 1.0 - B + B * (length / self._avg_len if self._avg_len else 1.0)
                contribution = idf * (tf * (K1 + 1.0)) / (tf + K1 * norm)
                scores[doc_id] = scores.get(doc_id, 0.0) + contribution * qf

        # 동점 시 doc_id 오름차순 — 결정론 보장.
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        return ranked[:limit]

    # ── 진단 ────────────────────────────────────────────────────

    @property
    def size(self) -> int:
        return len(self._docs)

    def idf_of(self, term: str) -> float:
        """진단용 — 특정 표현의 변별력 확인.

        '보안'처럼 코퍼스 전반에 흔한 말은 낮은 값이 나온다. v1이 STOPWORDS로
        손수 관리하던 판단을 이 값이 대체한다는 것을 눈으로 확인할 수 있다.
        """
        if not self._built:
            self.build()
        grams = char_bigrams(term)
        if not grams:
            return 0.0
        return sum(self._idf.get(g, 0.0) for g in grams) / len(grams)


def rrf(rankings: list[list[str]], *, k: int = 60) -> dict[str, float]:
    """Reciprocal Rank Fusion — 스케일이 다른 순위들을 정규화 없이 병합한다.

    BM25 점수와 정확 일치 여부는 단위가 달라 직접 더할 수 없다. RRF는 점수 대신
    **순위**만 쓰므로 이 문제를 우회한다.
    """
    scores: dict[str, float] = {}
    for ranking in rankings:
        for rank, doc_id in enumerate(ranking, start=1):
            scores[doc_id] = scores.get(doc_id, 0.0) + 1.0 / (k + rank)
    return scores
