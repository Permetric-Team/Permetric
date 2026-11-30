"""상주 워커 부하 측정 — 풀 크기 기본값의 근거(ADR D-28 v5 §13).

왜 필요한가:
  `CHAT_WORKER_POOL` 기본값은 추정으로 정할 값이 아니다. 워커 1개는 요청을
  **순차 처리**하므로 풀 크기가 곧 동시 처리 수이고, 워커 하나는 분석 전체와
  E2 색인을 메모리에 들고 있다. 너무 작으면 대기열이 길어지고, 너무 크면
  메모리를 낭비한다. 그 균형점을 측정으로 찾는다.

무엇을 재는가:
  1. 콜드 스타트   — 첫 요청(코퍼스·색인 구축)
  2. 웜 지연       — 캐시 적중 후 요청당 지연 (p50·p95)
  3. 풀 크기별     — 동시 요청 N개일 때 총 소요·처리량
  4. 워커당 메모리 — 풀 크기 상한의 근거

측정 원칙:
  LLM 은 끄고 잰다(`LLM_MODEL` 미설정). 네트워크 지연이 섞이면 **우리 코드의
  비용을 알 수 없다.** LLM 을 켜면 지연은 모델 응답시간이 지배하며, 그때는
  풀 크기가 아니라 타임아웃이 조절 손잡이가 된다.

실행:
    python -m analyzer.ismsp.bench_worker --report reports/chat-bench.json
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import threading
import time
from typing import Any

from .chat_cli import get_context
from .chat_worker import Worker

#: 측정에 쓰는 질문. 사다리의 서로 다른 단을 고르게 밟도록 섞는다.
QUESTIONS: tuple[str, ...] = (
    "가장 위험한 위반이 뭐야?",          # L0 순위
    "2.5.5 알려줘",                      # L1 직접 조회
    "S3 문제 있어?",                     # L2 검색
    "이 보고서 어떻게 읽어?",            # L3 제품 문서
    "몇 건이야?",                        # 집계
    "조치 계획 알려줘",                  # 전수 계획
    "ㅁㄴㅇㄹ",                          # L6 저신호
)


def _percentile(values: list[float], q: float) -> float:
    """선형 보간 없는 최근접 순위. 표본이 적을 때 과대 해석을 피한다."""
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return ordered[index]


def _load_analysis(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def measure_cold_start(analysis: dict[str, Any]) -> dict[str, Any]:
    """캐시가 비어 있을 때의 첫 요청 비용."""
    from . import chat_cli

    chat_cli._CTX_CACHE.clear()                            # noqa: SLF001

    started = time.perf_counter()
    get_context(analysis)
    build_ms = (time.perf_counter() - started) * 1000

    worker = Worker()
    started = time.perf_counter()
    worker.handle({"id": "1", "question": QUESTIONS[0],
                   "analysisId": "bench", "analysis": analysis})
    first_ms = (time.perf_counter() - started) * 1000

    return {"contextBuildMs": round(build_ms, 1), "firstRequestMs": round(first_ms, 1)}


def measure_warm(analysis: dict[str, Any], *, rounds: int = 20) -> dict[str, Any]:
    """캐시 적중 후 요청당 지연. 풀 크기와 무관한 '한 요청의 값'이다."""
    worker = Worker()
    worker.handle({"id": "0", "question": QUESTIONS[0],
                   "analysisId": "bench", "analysis": analysis})

    samples: list[float] = []
    for index in range(rounds):
        question = QUESTIONS[index % len(QUESTIONS)]
        started = time.perf_counter()
        worker.handle({"id": str(index + 1), "question": question,
                       "analysisId": "bench", "sessionId": "s1"})
        samples.append((time.perf_counter() - started) * 1000)

    return {
        "rounds": rounds,
        "p50Ms": round(statistics.median(samples), 1),
        "p95Ms": round(_percentile(samples, 0.95), 1),
        "maxMs": round(max(samples), 1),
        "meanMs": round(statistics.fmean(samples), 1),
    }


def measure_source_index(analysis: dict[str, Any]) -> dict[str, Any]:
    """E2 제품 소스 색인 비용 — **상주 워커가 존재하는 진짜 이유.**

    처음에 "제품 질문을 던져 재는" 방식으로 짰더니 0ms 가 나왔다. 색인이
    프로세스 전역(`chat_source._INDEX`)에 한 번만 만들어지는데, 그 앞의 어떤
    질문이든 사다리 L3 를 밟으면서 이미 만들어 두기 때문이다. 그대로 믿었다면
    "상주가 필요 없다"는 정반대 결론이 나왔을 것이다.

    그래서 **색인 구축 자체를 직접 잰다.** 이 값이 곧 요청마다 프로세스를
    새로 띄울 때 매번 무는 비용이다.
    """
    from . import chat_source

    chat_source._INDEX = None                              # noqa: SLF001

    started = time.perf_counter()
    index = chat_source.get_index(rebuild=True)
    build_ms = (time.perf_counter() - started) * 1000

    started = time.perf_counter()
    chat_source.get_index()                                # 두 번째는 캐시 적중
    cached_ms = (time.perf_counter() - started) * 1000

    chunks = list(index.chunks.values()) if hasattr(index.chunks, "values") else list(index.chunks)
    return {
        "buildMs": round(build_ms, 1),
        "cachedMs": round(cached_ms, 3),
        "chunks": len(chunks),
        "files": len({getattr(c, "path", "") for c in chunks}),
        "skipped": len(getattr(index, "skipped", ()) or ()),
    }


def _spawn_worker() -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-X", "utf8", "-m", "analyzer.ismsp.chat_worker"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, encoding="utf-8", bufsize=1,
    )


def _round_trip(proc: subprocess.Popen[str], payload: dict[str, Any]) -> None:
    """요청 1건. 진행 이벤트는 건너뛰고 최종 응답까지 읽는다."""
    assert proc.stdin and proc.stdout
    proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("worker died")
        if "event" not in json.loads(line):
            return


def measure_pool(
    analysis: dict[str, Any],
    *,
    sizes: tuple[int, ...] = (1, 2, 4),
    concurrent: int = 12,
) -> list[dict[str, Any]]:
    """풀 크기별 실제 벽시계.

    **진짜 프로세스를 띄워서 잰다.** 한 프로세스 안에서 나눗셈으로 환산하면
    GIL·파이프 대기 같은 실제 비용이 빠지고, 그러면 측정이 아니라 가정이 된다.
    각 풀은 프로덕션과 같은 라운드로빈 배정을 쓴다.
    """
    out: list[dict[str, Any]] = []

    for size in sizes:
        procs = [_spawn_worker() for _ in range(size)]
        try:
            # 캐시를 데운다 — 콜드 스타트는 따로 측정했다.
            warm_up = [
                threading.Thread(target=_round_trip, args=(proc, {
                    "id": "0", "question": QUESTIONS[0],
                    "analysisId": "bench", "analysis": analysis,
                }))
                for proc in procs
            ]
            for thread in warm_up:
                thread.start()
            for thread in warm_up:
                thread.join()

            threads = [
                threading.Thread(target=_round_trip, args=(procs[index % size], {
                    "id": str(index + 1),
                    "question": QUESTIONS[index % len(QUESTIONS)],
                    "analysisId": "bench",
                }))
                for index in range(concurrent)
            ]
            started = time.perf_counter()
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            wall_ms = (time.perf_counter() - started) * 1000
        finally:
            for proc in procs:
                proc.kill()

        out.append({
            "poolSize": size,
            "concurrentRequests": concurrent,
            "wallMs": round(wall_ms, 1),
            "throughputPerSec": round(concurrent / (wall_ms / 1000), 2) if wall_ms else 0,
            "perRequestMs": round(wall_ms / concurrent, 1),
        })
    return out


def measure_memory(analysis: dict[str, Any]) -> dict[str, Any]:
    """워커 1개가 들고 있는 상주 메모리. 풀 크기 상한의 근거."""
    try:
        import resource
    except ImportError:                                    # Windows
        return {"available": False}

    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    worker = Worker()
    worker.handle({"id": "1", "question": QUESTIONS[0],
                   "analysisId": "bench", "analysis": analysis})
    # E2 색인은 첫 제품 질문에서 만들어진다. 그것까지 포함해야 실측이다.
    worker.handle({"id": "2", "question": "이 보고서 어떻게 읽어?",
                   "analysisId": "bench"})
    after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    # ru_maxrss 는 리눅스에서 KB 단위다.
    return {"available": True, "peakRssMb": round(after / 1024, 1),
            "deltaMb": round((after - before) / 1024, 1)}


def run(report_path: str | None, analysis_path: str) -> dict[str, Any]:
    # LLM 을 끈 상태로 잰다 — 네트워크 지연이 섞이면 우리 코드의 비용을 모른다.
    os.environ.pop("LLM_MODEL", None)

    analysis = _load_analysis(analysis_path)
    result = {
        "analysis": analysis_path,
        "findings": len(analysis.get("findings") or analysis.get("threats") or []),
        "coldStart": measure_cold_start(analysis),
        "warm": measure_warm(analysis),
        "sourceIndex": measure_source_index(analysis),
        "pool": measure_pool(analysis),
        "memory": measure_memory(analysis),
    }

    if report_path:
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump(result, handle, ensure_ascii=False, indent=2)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="상주 워커 부하 측정")
    parser.add_argument("--analysis", default="reports/repo10-iam-chain.json")
    parser.add_argument("--report", default=None, help="결과 JSON 저장 경로")
    args = parser.parse_args()

    result = run(args.report, args.analysis)

    cold, warm, memory = result["coldStart"], result["warm"], result["memory"]
    print(f"분석 {result['analysis']} · 위반 {result['findings']}건")
    print(f"콜드 스타트  컨텍스트 {cold['contextBuildMs']}ms · 첫 요청 {cold['firstRequestMs']}ms")
    print(f"웜 지연      p50 {warm['p50Ms']}ms · p95 {warm['p95Ms']}ms · max {warm['maxMs']}ms")
    index = result["sourceIndex"]
    print(f"E2 색인      구축 {index['buildMs']}ms → 캐시 {index['cachedMs']}ms · "
          f"{index['chunks']}청크 / {index['files']}파일")
    if memory.get("available"):
        print(f"메모리       워커당 최대 {memory['peakRssMb']}MB (증가분 {memory['deltaMb']}MB)")
    print("풀 크기      " + " · ".join(
        f"{row['poolSize']}개 → {row['wallMs']}ms ({row['throughputPerSec']}req/s)"
        for row in result["pool"]
    ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
