"""부하 측정 하네스 스모크 시험.

측정값 자체를 단정하지 않는다 — 기계마다 다르기 때문이다. 대신 **하네스가
정직하게 재는지**를 본다. 특히 캐시를 비우지 않아 0ms 가 나오는 실수는
"상주 워커가 필요 없다"는 정반대 결론으로 이어지므로 시험으로 못 박는다.
"""
from __future__ import annotations

import json
import os

import pytest

from analyzer.ismsp import bench_worker

_REPORT = os.path.join(
    os.path.dirname(__file__), "..", "..", "reports", "repo10-iam-chain.json"
)


@pytest.fixture(scope="module")
def analysis() -> dict:
    with open(os.path.abspath(_REPORT), encoding="utf-8") as handle:
        return json.load(handle)


def test_percentile_uses_nearest_rank():
    """표본이 적을 때 보간하면 없는 값을 만들어낸다."""
    values = [1.0, 2.0, 3.0, 4.0]
    assert bench_worker._percentile(values, 0.0) == 1.0
    assert bench_worker._percentile(values, 1.0) == 4.0
    assert bench_worker._percentile([], 0.95) == 0.0
    # 보간이면 3.85 가 나온다. 최근접 순위이므로 실제 표본값이어야 한다.
    assert bench_worker._percentile(values, 0.95) in values


def test_source_index_build_is_actually_measured(analysis: dict):
    """색인 구축이 **0ms 로 측정되면 안 된다.**

    앞선 어떤 질문이든 사다리 L3 를 밟으며 색인을 만들어 둔다. 캐시를 비우지
    않고 재면 0ms 가 나오고, 그 숫자를 믿으면 상주 워커의 존재 이유가 사라진다.
    """
    # 일부러 먼저 색인을 만들어 둔다 — 실제 실행 순서를 재현한다.
    from analyzer.ismsp import chat_source

    chat_source.get_index()

    result = bench_worker.measure_source_index(analysis)

    assert result["buildMs"] > 0.0, "캐시를 비우지 않고 쟀다"
    assert result["chunks"] > 0 and result["files"] > 0
    # 캐시 적중은 구축보다 압도적으로 싸야 한다. 이 격차가 상주의 근거다.
    assert result["cachedMs"] < result["buildMs"]


def test_warm_latency_is_stable(analysis: dict):
    """웜 지연은 p50 ≤ p95 ≤ max 여야 한다(측정 자체의 정합성)."""
    warm = bench_worker.measure_warm(analysis, rounds=6)
    assert warm["p50Ms"] <= warm["p95Ms"] <= warm["maxMs"]
    assert warm["rounds"] == 6


def test_cold_start_costs_more_than_warm(analysis: dict):
    """콜드가 웜보다 싸게 나오면 캐시가 이미 데워진 것이다."""
    cold = bench_worker.measure_cold_start(analysis)
    warm = bench_worker.measure_warm(analysis, rounds=6)
    assert cold["firstRequestMs"] >= warm["p50Ms"]


def test_bench_does_not_measure_with_llm(monkeypatch, analysis: dict):
    """LLM 을 켠 채 재면 모델 응답시간이 우리 코드의 비용을 가린다."""
    monkeypatch.setenv("LLM_MODEL", "gemini/test")
    bench_worker.run(None, os.path.abspath(_REPORT))
    assert os.environ.get("LLM_MODEL") is None, "측정 전에 LLM 을 꺼야 한다"
