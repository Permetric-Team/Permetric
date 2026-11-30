"""상주 워커 — 프로세스 재사용(ADR D-28 v5 §13).

왜 필요한가:
  v1 은 채팅 메시지마다 `spawn(python)` 했다. v5 는 그 위에 코퍼스 구축이
  얹히는데, E2 색인만 수 초가 걸린다. 요청마다 새 프로세스를 띄우면 그 비용을
  매번 문다. 상주 워커는 다음을 프로세스 수명 동안 유지한다.

    - E1 검색 코퍼스 (분석 지문 기준 캐시)
    - E2 제품 소스 색인 (프로세스당 1회)
    - 대화 세션 (v1 은 이력이 서버에 도달조차 못 했다)
    - 감사 로그

프로토콜 — 개행 구분 JSON(NDJSON), 요청 1줄 → 응답 1줄:

    {"id":"1","question":"S3 문제 있어?","analysis":{...},"sessionId":"s1"}
    {"id":"1","ok":true,"result":{...}}

  후속 요청은 `analysis` 를 생략하고 `analysisId` 만 보내면 캐시를 쓴다.
  명령: {"cmd":"ping"} · {"cmd":"stats"} · {"cmd":"reset"} · {"cmd":"shutdown"}

동시성:
  워커 한 프로세스는 요청을 **순차 처리**한다. 병렬은 NestJS 가 워커 풀 +
  세마포어로 관리한다(스레드·GIL 복잡도를 프로세스 경계로 밀어낸다).

시간:
  `time.monotonic()` 을 **경과 측정에만** 쓴다. 판정·검색·검증은 시각을
  참조하지 않으므로 결정론 불변식은 유지된다.
"""
from __future__ import annotations

import json
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, TextIO

from . import chat_audit as audit
from . import chat_generate as generate_mod
from . import chat_session as session_mod
from .chat_agent import answer
from .chat_cli import compose, get_context

#: 요청 1건의 소프트 데드라인(초). 초과하면 사다리를 조기 종료하고
#: 지금까지의 근거로 답한다 — 빈손이 되지 않는다.
DEFAULT_TIMEOUT_S = 25.0

#: 분석 캐시 상한. get_context 가 자체 LRU 를 갖지만 별칭 표도 함께 제한한다.
_ALIAS_LIMIT = 16

PROTOCOL_VERSION = "worker/1"


def _now() -> float:
    """경과 측정 전용. 판정에는 쓰이지 않는다."""
    return time.monotonic()


@dataclass
class WorkerStats:
    started: int = 0
    completed: int = 0
    failed: int = 0
    blocked: int = 0
    timeouts: int = 0
    total_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            **self.__dict__,
            "avgMs": int(self.total_ms / self.completed) if self.completed else 0,
        }


@dataclass
class Worker:
    """요청을 처리하는 상주 상태. 테스트에서 직접 호출할 수 있다."""

    timeout_s: float = DEFAULT_TIMEOUT_S
    #: 주입하면 그것을 쓴다. 없으면 `LLM_MODEL` 이 설정된 경우에만 자동 배선한다.
    provider: Callable[..., Any] | None = None
    judge: Callable[..., bool] | None = None
    audit_path: str | None = None
    clock: Callable[[], float] = _now
    sessions: session_mod.SessionStore = field(default_factory=session_mod.SessionStore)
    stats: WorkerStats = field(default_factory=WorkerStats)
    _analyses: dict[str, dict[str, Any]] = field(default_factory=dict)
    _log: audit.AuditLog | None = None

    def __post_init__(self) -> None:
        self._log = audit.AuditLog(self.audit_path)

    # ── 분석 캐시 ────────────────────────────────────────────

    def remember_analysis(self, analysis_id: str, analysis: dict[str, Any]) -> None:
        """후속 요청이 `analysisId` 만으로 참조할 수 있게 보관한다."""
        if not analysis_id:
            return
        if len(self._analyses) >= _ALIAS_LIMIT:
            self._analyses.pop(next(iter(self._analyses)))
        self._analyses[analysis_id] = analysis

    def resolve_analysis(self, request: dict[str, Any]) -> dict[str, Any] | None:
        analysis = request.get("analysis")
        analysis_id = str(request.get("analysisId") or "")
        if isinstance(analysis, dict):
            self.remember_analysis(analysis_id, analysis)
            return analysis
        if analysis_id:
            return self._analyses.get(analysis_id)
        return None

    # ── 요청 처리 ────────────────────────────────────────────

    def handle(
        self,
        request: dict[str, Any],
        *,
        emit: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """요청 1건. **예외를 밖으로 던지지 않는다** — 워커가 죽으면 안 된다.

        `emit` 을 주면 진행 이벤트를 스트리밍한다(SSE 용). 최종 응답은 그와
        별개로 반환되므로, 스트림을 못 받는 클라이언트도 결과를 얻는다.
        """
        request_id = str(request.get("id") or "")

        command = str(request.get("cmd") or "")
        if command:
            return {"id": request_id, "ok": True, "result": self._command(command)}

        question = str(request.get("question") or "")
        analysis = self.resolve_analysis(request)
        if not isinstance(analysis, dict):
            return {
                "id": request_id, "ok": False,
                "error": "ANALYSIS_MISSING",
                "detail": "analysis 또는 캐시된 analysisId 가 필요합니다",
            }

        self.stats.started += 1
        started_at = self.clock()
        limit = float(request.get("timeoutS") or self.timeout_s)

        def expired() -> bool:
            return (self.clock() - started_at) >= limit

        session_id = str(request.get("sessionId") or "")
        session = (
            self.sessions.get(session_id, analysis_id=str(request.get("analysisId") or ""))
            if session_id else None
        )

        stream = bool(request.get("stream")) and emit is not None

        def on_event(event: str, payload: dict[str, Any]) -> None:
            if stream and emit is not None:
                emit({"id": request_id, "event": event, "payload": payload})

        provider, judge = self._llm(str(request.get("level") or ""))

        try:
            ctx = get_context(analysis)
            turn = answer(
                question, ctx,
                provider=provider,
                planner=generate_mod.build_planner(),
                judge=judge,
                session=session,
                level=request.get("level"),
                deadline=expired,
                on_event=on_event if stream else None,
            )
        except Exception as exc:                           # noqa: BLE001
            self.stats.failed += 1
            return {"id": request_id, "ok": False, "error": "HANDLER_FAILED",
                    "detail": repr(exc)[:300]}

        # 브리지(chat_cli)와 **같은 계약 형태**로 맞춘다. Turn 자체에는
        # answer·status·sources 가 없다(감사 로그 단위이기 때문).
        turn = compose(turn)

        elapsed_ms = int((self.clock() - started_at) * 1000)
        self.stats.completed += 1
        self.stats.total_ms += elapsed_ms
        if turn.get("blocked"):
            self.stats.blocked += 1
        if expired():
            self.stats.timeouts += 1
            turn.setdefault("trust", {}).setdefault("notes", []).append(
                "시간 제한으로 일부 조사를 생략했습니다."
            )

        if self._log is not None:
            self._log.record_turn(
                turn,
                session_id=session_id,
                analysis_id=str(request.get("analysisId") or ""),
                user_id=str(request.get("userId") or ""),
                rewritten=str((turn.get("resolution") or {}).get("rewritten") or ""),
                level=str(turn.get("level") or ""),
                shape=str(request.get("shape") or ""),
                prompt_version=str(request.get("promptVersion") or ""),
                latency_ms={"total": elapsed_ms},
            )

        turn["latencyMs"] = elapsed_ms
        return {"id": request_id, "ok": True, "result": turn}

    def _llm(self, level: str) -> tuple[Any, Any]:
        """이번 요청에 쓸 `(provider, judge)`.

        주입된 것이 있으면 그대로 쓴다(시험·오프라인). 없으면 `LLM_MODEL` 이
        설정됐을 때만 자동 배선한다. **없어도 정상 동작한다** — 결정론 경로가
        이미 답을 만들어 두기 때문이다.

        provider 는 읽기 수준을 프롬프트에 반영하므로 요청마다 만든다(클로저라
        비용이 없다). judge 는 수준과 무관하므로 한 번만 만들어 재사용한다.
        """
        if self.provider is not None:
            return self.provider, self.judge

        provider, judge = generate_mod.build_llm(level=level or "NORMAL")
        if judge is not None and self.judge is None:
            self.judge = judge
        return provider, self.judge

    def _command(self, command: str) -> dict[str, Any]:
        if command == "ping":
            return {"pong": True, "protocol": PROTOCOL_VERSION}
        if command == "stats":
            return {
                **self.stats.as_dict(),
                "sessions": len(self.sessions),
                "analyses": len(self._analyses),
                # 배포 후 "LLM 이 실제로 붙었나"를 한 번에 확인한다.
                "llm": bool(self.provider is not None or generate_mod.llm_configured()),
                "hr": self._log.hr_stats() if self._log else {},
            }
        if command == "reset":
            self.sessions = session_mod.SessionStore()
            self._analyses.clear()
            return {"reset": True}
        if command == "shutdown":
            return {"shutdown": True}
        return {"error": "UNKNOWN_COMMAND", "command": command}


# ─────────────────────────────────────────────────────────────
# NDJSON 루프
# ─────────────────────────────────────────────────────────────


def serve(
    worker: Worker | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """NDJSON 루프. 한 줄 읽고 한 줄 쓴다.

    **한 요청이 실패해도 루프를 멈추지 않는다.** 워커가 죽으면 캐시가 전부
    날아가고 다음 요청이 다시 수 초를 물기 때문이다.
    """
    worker = worker or Worker()
    source = stdin if stdin is not None else sys.stdin
    sink = stdout if stdout is not None else sys.stdout

    for line in source:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except ValueError as exc:
            sink.write(json.dumps(
                {"ok": False, "error": "BAD_JSON", "detail": str(exc)[:200]},
                ensure_ascii=False) + "\n")
            sink.flush()
            continue

        if not isinstance(request, dict):
            sink.write(json.dumps(
                {"ok": False, "error": "BAD_REQUEST"}, ensure_ascii=False) + "\n")
            sink.flush()
            continue

        def emit(event: dict[str, Any]) -> None:
            sink.write(json.dumps(event, ensure_ascii=False) + "\n")
            sink.flush()

        response = worker.handle(request, emit=emit)
        sink.write(json.dumps(response, ensure_ascii=False) + "\n")
        sink.flush()

        if str(request.get("cmd") or "") == "shutdown":
            break
    return 0


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="대화형 RAG 상주 워커")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S,
                        help="요청당 소프트 데드라인(초)")
    parser.add_argument("--audit", default=None, help="감사 로그 JSONL 경로")
    args = parser.parse_args()

    # stdout 은 NDJSON 전용이다. 라이브러리 출력은 stderr 로 보낸다.
    return serve(Worker(timeout_s=args.timeout, audit_path=args.audit))


if __name__ == "__main__":
    raise SystemExit(main())
