"""감사 로그(ADR D-28 v5 §9.3).

왜 필요한가:
  경로가 비결정적이어도 **사후 재현이 가능해야 한다.** 도구 호출 시퀀스와
  게이트 판정을 남기면 "왜 이렇게 답했는지"를 추적할 수 있다. 보안·컴플라이언스
  제품에서 이것은 기능이 아니라 요건이다.

기록 대상:
  turnId · sessionId · analysisId · userId(해시) · 질문(마스킹)
  toolCalls[{seq, tool, args, exhaustive, error}]
  claims[{kind, canonicalText, evidenceIds, gateResults}]
  hr · degraded · absenceTypes · ladder · latency

보안(D-26):
  - 질문 원문에 시크릿이 섞일 수 있으므로 **저장 전 마스킹**한다.
  - userId 는 원문을 남기지 않고 해시한다.
  - append-only. 기존 기록을 수정하지 않는다.

불변식: random·현재시각 미사용 — 시각은 **호출자가 주입**한다(결정론 테스트용).
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Any, Callable

from .chat_gate import mask_for_log

#: 한 필드에 남기는 최대 길이. 로그가 원본 데이터 저장소가 되면 안 된다.
_MAX_TEXT = 400
_MAX_ARG = 200


def hash_user(user_id: str, *, salt: str = "") -> str:
    """사용자 식별자는 원문을 남기지 않는다."""
    if not user_id:
        return ""
    digest = hashlib.sha256(f"{salt}{user_id}".encode("utf-8")).hexdigest()
    return f"u_{digest[:16]}"


def _clip(value: Any, limit: int = _MAX_TEXT) -> Any:
    if isinstance(value, str):
        return value[:limit]
    return value


def _safe_args(args: dict[str, Any] | None) -> dict[str, Any]:
    """도구 인자에도 사용자 입력이 섞인다(query 등). 마스킹·절단한다."""
    out: dict[str, Any] = {}
    for key, value in (args or {}).items():
        if isinstance(value, str):
            out[key] = mask_for_log(value)[:_MAX_ARG]
        elif isinstance(value, (int, float, bool)) or value is None:
            out[key] = value
        else:
            out[key] = _clip(json.dumps(value, ensure_ascii=False, default=str), _MAX_ARG)
    return out


@dataclass
class AuditRecord:
    """append-only 감사 기록 1건."""

    turn_id: str
    session_id: str = ""
    analysis_id: str = ""
    user_hash: str = ""
    timestamp: str = ""
    question: str = ""
    rewritten: str = ""
    ladder: tuple[str, ...] = ()
    blocked: dict[str, Any] | None = None
    tool_calls: tuple[dict[str, Any], ...] = ()
    source_citations: tuple[str, ...] = ()
    claims: tuple[dict[str, Any], ...] = ()
    hr: float = 0.0
    degraded: int = 0
    absence_types: tuple[str, ...] = ()
    level: str = ""
    shape: str = ""
    model_id: str = ""
    prompt_version: str = ""
    latency_ms: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "turnId": self.turn_id,
            "sessionId": self.session_id,
            "analysisId": self.analysis_id,
            "userHash": self.user_hash,
            "timestamp": self.timestamp,
            "question": self.question,
            "rewritten": self.rewritten,
            "ladder": list(self.ladder),
            "blocked": self.blocked,
            "toolCalls": [dict(c) for c in self.tool_calls],
            "sourceCitations": list(self.source_citations),
            "claims": [dict(c) for c in self.claims],
            "hr": round(self.hr, 4),
            "degraded": self.degraded,
            "absenceTypes": list(self.absence_types),
            "level": self.level,
            "shape": self.shape,
            "modelId": self.model_id,
            "promptVersion": self.prompt_version,
            "latencyMs": dict(self.latency_ms),
        }


def build_record(
    turn: dict[str, Any],
    *,
    turn_id: str,
    session_id: str = "",
    analysis_id: str = "",
    user_id: str = "",
    timestamp: str = "",
    rewritten: str = "",
    level: str = "",
    shape: str = "",
    model_id: str = "",
    prompt_version: str = "",
    latency_ms: dict[str, int] | None = None,
) -> AuditRecord:
    """응답 1건을 감사 기록으로 변환한다. **마스킹은 여기서 강제된다.**"""
    claims = turn.get("claims") or []
    citations = [
        evidence_id
        for claim in claims
        for evidence_id in (claim.get("evidenceIds") or [])
        if isinstance(evidence_id, str) and evidence_id.startswith("source:")
    ]

    return AuditRecord(
        turn_id=turn_id,
        session_id=session_id,
        analysis_id=analysis_id,
        user_hash=hash_user(user_id),
        timestamp=timestamp,
        question=mask_for_log(str(turn.get("question") or ""))[:_MAX_TEXT],
        rewritten=mask_for_log(rewritten)[:_MAX_TEXT],
        ladder=tuple(turn.get("ladder") or ()),
        blocked=turn.get("blocked"),
        tool_calls=tuple(
            {
                "seq": call.get("seq"),
                "tool": call.get("tool"),
                "args": _safe_args(call.get("args")),
                "exhaustive": bool(call.get("exhaustive")),
                "error": call.get("error"),
            }
            for call in (turn.get("toolCalls") or [])
        ),
        source_citations=tuple(dict.fromkeys(citations)),
        claims=tuple(
            {
                "kind": claim.get("kind"),
                "canonicalText": _clip(claim.get("canonicalText") or claim.get("text")),
                "evidenceIds": list(claim.get("evidenceIds") or []),
                "absenceType": claim.get("absenceType"),
            }
            for claim in claims
        ),
        hr=float((turn.get("trust") or {}).get("hr") or 0.0),
        degraded=int((turn.get("trust") or {}).get("degraded") or 0),
        absence_types=tuple(
            str(c.get("absenceType")) for c in claims if c.get("absenceType")
        ),
        level=level,
        shape=shape,
        model_id=model_id,
        prompt_version=prompt_version,
        latency_ms=dict(latency_ms or {}),
    )


class AuditLog:
    """append-only 저장소.

    파일 경로를 주면 JSONL 로 쓰고, 없으면 메모리에만 쌓는다(테스트·개발).
    시각은 주입받는다 — 현재시각을 직접 읽지 않아 결정론 테스트가 가능하다.
    """

    def __init__(
        self,
        path: str | None = None,
        *,
        clock: Callable[[], str] | None = None,
        limit: int = 1000,
    ) -> None:
        self.path = path
        self._clock = clock
        self._records: list[dict[str, Any]] = []
        self._limit = limit
        self._seq = 0

    def next_turn_id(self, prefix: str = "t") -> str:
        """결정론 순번. uuid·현재시각을 쓰지 않는다."""
        self._seq += 1
        return f"{prefix}_{self._seq:06d}"

    def append(self, record: AuditRecord) -> dict[str, Any]:
        if not record.timestamp and self._clock is not None:
            record.timestamp = self._clock()
        payload = record.as_dict()

        self._records.append(payload)
        if len(self._records) > self._limit:
            del self._records[: len(self._records) - self._limit]

        if self.path:
            try:
                os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
                with open(self.path, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
            except OSError:
                # 로그 실패가 응답을 막아서는 안 된다.
                pass
        return payload

    def record_turn(self, turn: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        turn_id = kwargs.pop("turn_id", None) or self.next_turn_id()
        return self.append(build_record(turn, turn_id=turn_id, **kwargs))

    # ── 조회 ────────────────────────────────────────────────

    @property
    def records(self) -> list[dict[str, Any]]:
        return list(self._records)

    def by_turn(self, turn_id: str) -> dict[str, Any] | None:
        for record in reversed(self._records):
            if record.get("turnId") == turn_id:
                return record
        return None

    def replay(self, turn_id: str) -> list[dict[str, Any]]:
        """그 턴이 실제로 호출한 도구 시퀀스 — 사후 재현의 재료."""
        record = self.by_turn(turn_id)
        return list(record.get("toolCalls") or []) if record else []

    def hr_stats(self) -> dict[str, Any]:
        """HR 추이 — 도구·코퍼스 품질의 선행 지표(ADR §7.3)."""
        values = [float(r.get("hr") or 0.0) for r in self._records]
        degraded = [int(r.get("degraded") or 0) for r in self._records]
        blocked = sum(1 for r in self._records if r.get("blocked"))
        return {
            "turns": len(values),
            "hrMean": round(sum(values) / len(values), 4) if values else 0.0,
            "hrMax": max(values) if values else 0.0,
            "degradedTurns": sum(1 for d in degraded if d >= 2),
            "blockedTurns": blocked,
            # L6 비율이 높으면 "아무것도 모르는 챗봇"으로 보인다는 신호다.
            "l6OnlyTurns": sum(
                1 for r in self._records if list(r.get("ladder") or []) == ["L6"]
            ),
        }
