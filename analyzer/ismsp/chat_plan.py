"""조사 계획 — **무엇을 찾아볼지 LLM 이 정한다.** (v6 층 2)

왜 이 단계가 생겼는가:

  지금까지 "무엇을 조사할지" 는 `detect_intents()` 의 정규식 20개가 정했다.
  사용자가 쓸 말을 미리 다 적는다는 전제인데, 현실 표본 47문항에서 **66%**
  가 어느 정규식에도 걸리지 않았다. 걸리지 않으면 검색으로 새고, 검색은
  낱말만 겹치면 무엇이든 집어온다 — "그 위협에 대해 설명해" 에
  ISMS-P 3.5.3(정보주체에 대한 통지)이 답으로 나온 이유다.

  판단이 필요한 자리에 낱말 대조를 앉혀 두었던 것이다. 그 자리를 LLM 에게
  넘긴다.

이 단계가 **하지 않는** 것:

  - 판정하지 않는다. 도구는 전부 읽기 전용이고, 반환값은 원장에 그대로
    기록된다. LLM 이 도구를 잘못 골라도 지어낼 수는 없다 — 엉뚱한 근거를
    모을 뿐이고 그것은 게이트가 아니라 답변 품질로 드러난다.
  - 사다리를 대체하지 않는다. 결정론 사다리는 **바닥**으로 계속 돈다.
    LLM 이 죽거나 느리면 지금과 똑같이 동작한다 — 나빠질 수 없는 구조다.

프로바이더 규약:
  `planner(messages: dict[str, str]) -> str | dict` 하나만 요구한다.
  특정 벤더의 function-calling API 에 묶이지 않도록 **텍스트 입출력**으로
  정의한다. 모델이 JSON 을 못 뱉으면 빈 계획이 되고, 그러면 사다리만 남는다.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from .chat_tools import TOOLS

#: 한 번의 계획에서 허용하는 최대 도구 호출 수.
#: 전체 예산(`chat_agent.MAX_TOOL_CALLS`)의 일부만 쓴다 — 사다리와 마지막
#: 단(L6)이 쓸 몫을 남겨야 한다. 예산이 바닥나면 개요를 못 받고, 그때
#: 근거 없는 문장이 만들어졌던 사고가 있었다.
MAX_PLANNED_CALLS = 4

SYSTEM_PROMPT = """당신은 IaC 보안 분석 결과를 조사하는 도우미입니다.

사용자의 질문에 답하려면 **어떤 도구를 어떤 인자로 불러야 하는지**만
정합니다. 답을 쓰지 않습니다. 판정하지 않습니다.

규칙:
- 아래 도구 목록에 있는 이름만 씁니다.
- 인자는 각 도구의 스키마를 따릅니다.
- 이미 모은 근거로 충분하면 빈 배열을 돌려줍니다.
- 최대 4개까지만 고릅니다. 확실한 것부터 순서대로 놓습니다.

출력은 아래 JSON 하나만. 설명·코드펜스 금지.
{"calls": [{"tool": "도구이름", "args": {}}]}
"""


@dataclass(frozen=True)
class PlannedCall:
    tool: str
    args: dict[str, Any]


def build_plan_messages(
    question: str,
    *,
    specs: list[dict[str, Any]],
    already: Iterable[str] = (),
    history: list[dict[str, str]] | None = None,
    resolution: dict[str, Any] | None = None,
) -> dict[str, str]:
    """계획 단계에 넘길 system/user 메시지.

    `already` 에 **이미 부른 도구**를 넣는 것이 중요하다. 넣지 않으면 모델이
    사다리가 방금 부른 것을 다시 부르며 예산만 태운다.
    """
    parts: list[str] = []

    if history:
        lines = [f"- {h.get('q', '')}" for h in history[-3:]]
        parts.append("[최근 대화]\n" + "\n".join(lines))

    if resolution and resolution.get("resolvedReferences"):
        pairs = ", ".join(
            f"{r['surface']}→{r['resolved']}"
            for r in resolution["resolvedReferences"]
        )
        parts.append(f"[지시대명사 해소] {pairs}")

    parts.append(f"[질문]\n{question}")

    seen = sorted({name for name in already if name})
    if seen:
        parts.append("[이미 모은 근거(도구)]\n" + ", ".join(seen))

    parts.append("[도구 목록]\n" + json.dumps(specs, ensure_ascii=False))
    return {"system": SYSTEM_PROMPT, "user": "\n\n".join(parts)}


_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL)


def parse_plan(raw: Any) -> list[PlannedCall]:
    """모델 출력에서 도구 호출 목록을 뽑는다.

    **형식이 어긋나면 빈 목록이다.** 예외를 던지지 않는다 — 계획 단계가
    실패해도 결정론 사다리가 이미 답을 만들어 두었으므로 사용자는 빈손이
    되지 않는다.
    """
    if isinstance(raw, dict):
        payload: Any = raw
    else:
        text = str(raw or "").strip()
        if not text:
            return []
        match = _FENCE.search(text)
        if match:
            text = match.group(1).strip()
        else:
            start, end = text.find("{"), text.rfind("}")
            if start < 0 or end <= start:
                return []
            text = text[start:end + 1]
        try:
            payload = json.loads(text)
        except (ValueError, TypeError):
            return []

    calls = payload.get("calls") if isinstance(payload, dict) else None
    if not isinstance(calls, list):
        return []

    out: list[PlannedCall] = []
    for item in calls:
        if not isinstance(item, dict):
            continue
        name = item.get("tool")
        # **없는 도구는 여기서 버린다.** `call()` 도 막지만, 버려질 호출로
        # 예산을 태우지 않는 편이 낫다.
        if not isinstance(name, str) or name not in TOOLS:
            continue
        args = item.get("args")
        out.append(PlannedCall(name, dict(args) if isinstance(args, dict) else {}))
        if len(out) >= MAX_PLANNED_CALLS:
            break
    return out


def plan_and_collect(
    question: str,
    collector: Any,
    planner: Callable[[dict[str, str]], Any] | None,
    *,
    specs: list[dict[str, Any]],
    already: Iterable[str] = (),
    history: list[dict[str, str]] | None = None,
    resolution: dict[str, Any] | None = None,
) -> list[tuple[str, Any]]:
    """계획을 세우고 실행해 근거를 모은다. 실패하면 빈 목록.

    반환값은 사다리 각 단과 같은 모양이라 호출부가 그대로 이어 붙일 수 있다.
    """
    if planner is None:
        return []

    messages = build_plan_messages(
        question, specs=specs, already=already,
        history=history, resolution=resolution,
    )
    try:
        raw = planner(messages)
    except Exception:                                       # noqa: BLE001
        return []

    gathered: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for planned in parse_plan(raw):
        key = f"{planned.tool}:{json.dumps(planned.args, sort_keys=True, ensure_ascii=False)}"
        if key in seen:
            continue
        seen.add(key)
        evidence_id, result = collector.run(planned.tool, planned.args)
        if not evidence_id:            # 예산 소진
            break
        if isinstance(result, dict) and not result.get("error"):
            gathered.append((evidence_id, result))
    return gathered
