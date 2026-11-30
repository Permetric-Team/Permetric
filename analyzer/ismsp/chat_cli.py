"""대화형 RAG stdin/stdout 브리지(ADR D-28 v5).

NestJS 서버가 JSON 을 stdin 으로 전달하면 응답 사다리를 실행하고 JSON 을
stdout 으로 반환한다.

v1 대비:
  - 검색기·코퍼스를 **분석 지문 기준으로 캐시**한다. v1 은 매 메시지마다
    분석 전체를 재구성했다(ADR §13). 상주 워커에서 특히 효과가 크다.
  - 응답 사다리 L1~L7 과 검증 게이트 G0~G9 를 통과한 결과만 내보낸다.
  - LLM 없이도 동작한다. provider 가 없으면 결정론 경로만 타며 HR = 0 이다.

호환성:
  기존 계약({answer, status, sources})을 유지하고 필드를 **추가**만 한다.
  status 는 LLM | NO_CONTEXT | FALLBACK | BLOCKED.

중요:
  stdout 은 NestJS 와의 JSON 통신 전용이다. LiteLLM 등의 부가 출력은
  stderr 로 보낸다. stdout 에는 최종 JSON 하나만 출력되어야 한다.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
from typing import Any

from . import chat_generate as generate_mod
from .chat_agent import answer as run_ladder
from .chat_retrieve import build_retriever
from .chat_tools import ToolContext

#: 분석 지문 → ToolContext. 상주 워커에서 재사용된다.
_CTX_CACHE: dict[str, ToolContext] = {}
_CACHE_LIMIT = 8


def _fingerprint(analysis: dict[str, Any]) -> str:
    """같은 분석인지 판별하는 안정적 지문. 현재시각·random 미사용."""
    try:
        blob = json.dumps(analysis, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        blob = repr(analysis)
    return hashlib.sha1(blob.encode("utf-8"), usedforsecurity=False).hexdigest()


def get_context(analysis: dict[str, Any]) -> ToolContext:
    key = _fingerprint(analysis)
    cached = _CTX_CACHE.get(key)
    if cached is not None:
        return cached
    ctx = ToolContext(analysis, build_retriever(analysis))
    if len(_CTX_CACHE) >= _CACHE_LIMIT:
        _CTX_CACHE.pop(next(iter(_CTX_CACHE)))
    _CTX_CACHE[key] = ctx
    return ctx


def _fallback(answer_text: str, *, status: str = "FALLBACK") -> dict[str, Any]:
    return {"answer": answer_text, "status": status, "sources": [],
            "claims": [], "blocks": [], "suggestions": [], "trust": {}}


def _status_of(turn: dict[str, Any]) -> str:
    if turn.get("blocked"):
        return "BLOCKED"
    degraded = int((turn.get("trust") or {}).get("degraded") or 0)
    if degraded >= 2:
        return "FALLBACK"
    return "LLM"


def _sources_of(turn: dict[str, Any]) -> list[dict[str, Any]]:
    """사용자에게 보여줄 근거 목록. 인용된 것만 담는다."""
    seen: list[dict[str, Any]] = []
    cited = {i for c in turn.get("claims") or [] for i in (c.get("evidenceIds") or [])}
    for call in turn.get("toolCalls") or []:
        args = call.get("args") or {}
        arg_text = ",".join(
            f"{k}={v}" for k, v in sorted(args.items()) if v not in (None, "")
        )
        evidence_id = f"tool:{call['tool']}({arg_text})" if arg_text else f"tool:{call['tool']}()"
        if evidence_id not in cited:
            continue
        seen.append({
            "source": call["tool"],
            "id": evidence_id,
            "title": call["tool"],
            "exhaustive": call.get("exhaustive", False),
        })
    return seen


def compose(turn: dict[str, Any]) -> dict[str, Any]:
    """사다리 결과(`Turn.as_dict()`)를 **API 계약 형태**로 옮긴다.

    `Turn` 은 감사 로그의 단위라 `answer`·`status`·`sources` 를 갖지 않는다.
    그 셋은 표시용 파생값이다. 브리지(`chat_cli`)와 상주 워커(`chat_worker`)가
    **같은 함수를 쓰도록** 여기 한 곳에 둔다 — 두 경로가 다른 모양을 내보내면
    프런트가 한쪽에서만 동작한다(실제로 그럴 뻔했다).
    """
    claims = turn.get("claims") or []
    answer_text = " ".join(str(c.get("text") or "") for c in claims).strip()

    return {
        **turn,
        "answer": answer_text,
        "status": _status_of(turn),
        "sources": _sources_of(turn),
        "claims": claims,
        "blocks": turn.get("blocks") or [],
        "suggestions": turn.get("suggestions") or [],
        "trust": turn.get("trust") or {},
        "ladder": turn.get("ladder") or [],
        "blocked": turn.get("blocked"),
    }


def run_chat(payload: dict[str, Any]) -> dict[str, Any]:
    """대화형 RAG 전체 파이프라인.

    입력:  {"question": "...", "analysis": {...}}
    출력:  {"answer", "status", "sources", "claims", "blocks",
            "suggestions", "trust", "ladder"}
    """
    if not isinstance(payload, dict):
        return _fallback("입력 데이터 형식이 올바르지 않습니다.")

    question = str(payload.get("question") or "").strip()
    analysis = payload.get("analysis")

    if not question:
        return _fallback("질문을 입력해 주세요.")
    if not isinstance(analysis, dict):
        return _fallback("분석 결과 형식이 올바르지 않습니다.")

    try:
        ctx = get_context(analysis)
    except Exception as exc:                          # noqa: BLE001
        print(f"context build failed: {exc!r}", file=sys.stderr)
        return _fallback("분석 결과를 대화형 형식으로 변환하지 못했습니다.")

    # LLM 은 있으면 쓰고 없으면 그만이다. 없어도 사다리는 답을 만든다.
    provider, judge = generate_mod.build_llm()

    try:
        turn = run_ladder(
            question, ctx, provider=provider, judge=judge,
            planner=generate_mod.build_planner(),
        )
    except Exception as exc:                          # noqa: BLE001
        print(f"ladder failed: {exc!r}", file=sys.stderr)
        return _fallback("응답을 생성하지 못했습니다.")

    return compose(turn)


def _run_safely(payload: dict[str, Any]) -> dict[str, Any]:
    """stdout 오염 방지 — 라이브러리 부가 출력을 stderr 로 돌린다."""
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        result = run_chat(payload)
    extra = captured.getvalue()
    if extra.strip():
        sys.stderr.write(extra if extra.endswith("\n") else extra + "\n")
        sys.stderr.flush()
    return result


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except (OSError, ValueError) as exc:
        print(f"stdin parse failed: {exc!r}", file=sys.stderr)
        payload = {}

    result = _run_safely(payload if isinstance(payload, dict) else {})
    sys.stdout.write(json.dumps(result, ensure_ascii=False))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
