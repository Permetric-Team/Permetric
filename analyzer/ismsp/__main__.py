"""ISMS-P 매퍼 CLI 브릿지 — API(Node)에서 호출.

stdin으로 {report, metadata, usage_manifest?, usage_state?, withExplanations?} JSON을 받아,
ISMS-P 보고서를 stdout으로 반환한다.
결정론 유지: metadata는 호출측(Node)에서 주입한다.

withExplanations=true면 설명 후처리까지 수행한다(RAG 미연결 시 템플릿/폴백).
기본값 false — 엔진 원본 출력(explanationKo=null)을 그대로 반환.

사용: python -m analyzer.ismsp < input.json > output.json
"""
from __future__ import annotations

import json
import sys

from analyzer.ismsp import apply_explanations, build_isms_p_report


def _load_rag_fn():
    """RAG 생성 함수 로드. 미구현이면 None(→ 템플릿/폴백만 적용).

    RAG 담당이 analyzer/ismsp/rag.py에 generate_explanations(controls)를
    구현하면 자동으로 연결된다.
    """
    try:
        from analyzer.ismsp.rag import generate_explanations  # type: ignore

        return generate_explanations
    except Exception:
        return None


def main() -> int:
    # Windows 콘솔 기본 인코딩(cp949)에서도 한글이 깨지지 않도록 stdout/stdin을
    # UTF-8로 재구성한다. reconfigure는 Python 3.7+에서 지원되며, 파이프로 연결된
    # 환경(Node spawn)에서도 안전하게 동작한다.
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        sys.stdin.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        # 구버전 Python 등 reconfigure 미지원 환경은 그대로 진행(리눅스/맥은 기본 UTF-8).
        pass

    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError as e:
        print(f"invalid input json: {e}", file=sys.stderr)
        return 2

    report = payload.get("report")
    metadata = payload.get("metadata")
    usage_manifest = payload.get("usage_manifest")  # None 허용(입력 없음 = fail-closed)
    usage_state = payload.get("usage_state")  # "UNMATCHED"면 미매칭 사유로 구분(판정 불변)
    with_explanations = bool(payload.get("withExplanations", False))

    if report is None or metadata is None:
        print("missing 'report' or 'metadata'", file=sys.stderr)
        return 2

    out = build_isms_p_report(
        report, metadata, usage_manifest=usage_manifest, usage_state=usage_state
    )

    if with_explanations:
        out = apply_explanations(out, rag_fn=_load_rag_fn())

    # stdout이 위에서 UTF-8로 재구성되었으므로 일반 json.dump로 안전하게 출력된다.
    json.dump(out, sys.stdout, ensure_ascii=False)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
