"""검색 골든셋 평가 — recall@k 측정(ADR D-28 v5 P0).

왜 필요한가:
  측정 수단 없이 검색기를 바꾸면 나아졌는지 알 수 없고, 문턱값 튜닝이
  끝없는 술래잡기가 된다. 기존 `rag_evaluation.py`는 explanationKo 품질
  평가지 **검색 평가가 아니다**.

실행:
    python -m analyzer.ismsp.eval_retrieval
    python -m analyzer.ismsp.eval_retrieval reports/repo10-iam-chain.json --k 5
    python -m analyzer.ismsp.eval_retrieval --verbose

채점 규약:
    expect: ["docId 접두사", ...]   하나라도 상위 k에 들면 성공
    expect: ["*"]                   0건이 아니면 성공(라우팅 대상 질의)
    expect: ["-"]                   예외만 안 나면 성공(견고성 확인)

불변식: 네트워크·random·현재시각 미사용.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass

import yaml

from .chat_retrieve import build_retriever

_GOLDEN_PATH = os.path.join(os.path.dirname(__file__), "chat_goldenset.yaml")


@dataclass
class CaseResult:
    query: str
    passed: bool
    expect: list[str]
    got: list[str]
    note: str = ""


def _matches(expect: list[str], got: list[str]) -> bool:
    if not expect:
        return bool(got)
    if expect == ["-"]:
        return True                      # 예외 없이 반환되기만 하면 통과
    if expect == ["*"]:
        return len(got) > 0              # 0건으로 죽지만 않으면 통과
    return any(g.startswith(e) for e in expect for g in got)


def run(report_path: str | None = None, *, k: int = 5, verbose: bool = False) -> int:
    with open(_GOLDEN_PATH, encoding="utf-8") as handle:
        golden = yaml.safe_load(handle) or {}

    cases = golden.get("cases") or []
    path = report_path or golden.get("report")
    if not path or not os.path.exists(path):
        print(f"[!] 리포트를 찾을 수 없습니다: {path}", file=sys.stderr)
        return 2

    with open(path, encoding="utf-8") as handle:
        analysis = json.load(handle)

    retriever = build_retriever(analysis)
    results: list[CaseResult] = []

    for case in cases:
        query = str(case.get("q", ""))
        expect = [str(e) for e in (case.get("expect") or [])]
        try:
            got = [h.doc_id for h in retriever.search(query, limit=k)]
        except Exception as exc:                      # noqa: BLE001
            results.append(
                CaseResult(query, False, expect, [f"EXCEPTION: {exc!r}"],
                           str(case.get("note", "")))
            )
            continue
        results.append(
            CaseResult(query, _matches(expect, got), expect, got,
                       str(case.get("note", "")))
        )

    passed = sum(1 for r in results if r.passed)
    total = len(results)

    print(f"코퍼스 {retriever.size}개 문서 · 리포트 {os.path.basename(path)}")
    print(f"recall@{k}  {passed}/{total}  ({passed / total:.1%})\n" if total else "")

    for result in results:
        mark = "PASS" if result.passed else "FAIL"
        print(f"  [{mark}] {result.query!r}")
        if verbose or not result.passed:
            print(f"         expect={result.expect}")
            print(f"         got   ={result.got[:k]}")
            if result.note:
                print(f"         note  ={result.note}")

    failed = total - passed
    if failed:
        print(f"\n{failed}건 실패")
    return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="대화형 RAG 검색 골든셋 평가")
    parser.add_argument("report", nargs="?", default=None,
                        help="분석 리포트 JSON 경로(생략 시 골든셋 기본값)")
    parser.add_argument("--k", type=int, default=5, help="recall@k 의 k (기본 5)")
    parser.add_argument("--verbose", action="store_true", help="통과 항목도 상세 출력")
    args = parser.parse_args()
    return run(args.report, k=args.k, verbose=args.verbose)


if __name__ == "__main__":
    raise SystemExit(main())
