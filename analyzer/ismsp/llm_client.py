"""LLM provider 단일 호출 모듈.

프로젝트 전체에서 실제 LLM API를 직접 호출하는 곳은 이 파일 하나로 제한한다.

환경변수:
    LLM_MODEL
        예:
        gemini/gemini-2.5-flash
        bedrock/...

    LLM_TEMPERATURE
        기본값: 0.2

목적:
- Gemini / AWS Bedrock 등 provider 변경을 코드 수정 없이 처리한다.
- LiteLLM을 통해 provider별 호출 방식을 통일한다.
- API 오류가 상위 RAG 파이프라인 전체를 깨뜨리지 않도록
  예외는 호출 계층에서 전달하고, chat_generate.build_llm()이 흡수한다.
"""

from __future__ import annotations

import os
from typing import Any

from litellm import completion


DEFAULT_TEMPERATURE = 0.2

#: 한 번의 LLM 호출에 허용하는 시간(초).
#:
#: 왜 필요한가: 예전에는 상한이 **없었다.** 무료 등급에서 요청이 몰리면
#: 제공자가 429 로 물리고 클라이언트가 백오프하며 매달리는데, 그동안 워커
#: 예산(25초)과 API 예산(30초)이 함께 타버렸다. 그러면 사용자는
#: "질문 처리 실패" 만 본다 — 결정론 경로가 **122ms** 에 만들어둔 답까지
#: 함께 버려진다.
#:
#: 한 요청에 왕복은 보통 둘이다(문장 작성 + 교차검증). 10초면 둘을 합쳐도
#: 워커 예산 안에 들어온다.
DEFAULT_TIMEOUT_S = 10.0


def _get_timeout() -> float:
    """호출당 시간 상한. `LLM_TIMEOUT_S` 로 조정한다."""
    raw = str(os.getenv("LLM_TIMEOUT_S") or "").strip()
    try:
        value = float(raw) if raw else DEFAULT_TIMEOUT_S
    except ValueError:
        value = DEFAULT_TIMEOUT_S
    return max(1.0, min(value, 60.0))


def _get_model() -> str:
    """환경변수에서 현재 사용할 LLM 모델을 가져온다."""

    model = str(
        os.getenv("LLM_MODEL") or ""
    ).strip()

    if not model:
        raise RuntimeError(
            "LLM_MODEL environment variable is not configured."
        )

    return model


def _get_temperature() -> float:
    """LLM temperature 환경변수를 안전하게 읽는다."""

    raw = str(
        os.getenv(
            "LLM_TEMPERATURE",
            str(DEFAULT_TEMPERATURE),
        )
    ).strip()

    try:
        temperature = float(raw)

    except ValueError:
        temperature = DEFAULT_TEMPERATURE

    # 지나치게 큰/작은 값 방지
    return max(
        0.0,
        min(
            temperature,
            2.0,
        ),
    )


def generate_answer(
    system_prompt: str,
    user_prompt: str,
) -> str:
    """LiteLLM을 통해 현재 설정된 모델로 답변을 생성한다.

    이 함수가 프로젝트에서 실제 LLM을 호출하는 유일한 진입점이다.

    provider 선택은 LLM_MODEL 환경변수의 모델 문자열로 결정한다.

    예:
        gemini/gemini-2.5-flash
        bedrock/...

    반환:
        생성된 assistant 답변 문자열

    오류:
        provider/API 오류는 이 함수 밖으로 전달한다.
        상위 chat_generate.make_provider()가 안전하게 흡수한다
        (LLM 장애가 응답을 막지 않는다 — 결정론 경로가 이미 답을 만든다).
    """

    system_prompt = str(
        system_prompt or ""
    ).strip()

    user_prompt = str(
        user_prompt or ""
    ).strip()

    if not user_prompt:
        raise ValueError(
            "user_prompt is empty."
        )

    model = _get_model()
    temperature = _get_temperature()

    response: Any = completion(
        model=model,
        messages=[
            {
                "role": "system",
                "content": system_prompt,
            },
            {
                "role": "user",
                "content": user_prompt,
            },
        ],
        temperature=temperature,
        # 상한을 두지 않으면 제공자가 물릴 때 요청 전체가 함께 죽는다.
        timeout=_get_timeout(),
        # 재시도도 예산을 쓴다. 실패하면 결정론 경로가 이미 답을 갖고 있으므로
        # 여기서 오래 매달릴 이유가 없다.
        num_retries=1,
    )

    choices = getattr(
        response,
        "choices",
        None,
    )

    if not choices:
        raise RuntimeError(
            "LLM response has no choices."
        )

    message = getattr(
        choices[0],
        "message",
        None,
    )

    if message is None:
        raise RuntimeError(
            "LLM response has no message."
        )

    content = getattr(
        message,
        "content",
        None,
    )

    answer = str(
        content or ""
    ).strip()

    if not answer:
        raise RuntimeError(
            "LLM returned an empty answer."
        )

    return answer