"""대화형 RAG LLM 배선 점검 — 실제로 한 번 물어본다.

왜 필요한가:
  워커를 맨손으로 띄우면 `llm: false` 가 나온다. `LLM_MODEL` 은 `.env` 에
  있고, 그 파일은 **NestJS 가 뜰 때** 읽어서 파이썬 워커에게 물려주기
  때문이다. 셸에서 파이썬만 실행하면 그 경로를 타지 않는다.

  이 스크립트는 그 과정을 흉내 내서 `.env` 를 직접 읽고, 진짜 질문을 한 번
  던져 본다. 서버를 띄우지 않고도 "모델 이름이 맞나 · 키가 유효한가 ·
  응답이 검증을 통과하나"를 한 번에 확인할 수 있다.

실행 (레포 루트에서):
    python scripts/check-chat-llm.py

주의:
  실제 LLM 을 호출하므로 요금이 조금 발생한다(질문 1건).
  API 키는 출력하지 않는다.
"""
from __future__ import annotations

import json
import os
import sys

# `python scripts/check-chat-llm.py` 로 실행하면 sys.path[0] 이 scripts/ 가 되어
# analyzer 를 못 찾는다. 레포 루트를 먼저 올린다.
sys.path.insert(0, os.getcwd())

ENV_PATH = os.path.join("apps", "api", ".env")

#: 점검용 최소 분석. 진짜 레포 결과가 없어도 파이프라인 전체가 돈다.
ANALYSIS = {
    "threats": [
        {
            "id": "T-001",
            "ruleId": "S3-PUBLIC",
            "severity": "critical",
            "tier": "CONFIRMED",
            "titleKo": "S3 버킷 공개 노출",
            "resource": "bucket/check-sample",
        }
    ],
    "evidence": [],
    "graph": {"nodes": [], "edges": []},
    "unusedPermissions": [],
    "ismsp": {"controls": []},
    "report": {"summary": {}},
}

QUESTION = "가장 위험한 위반이 뭐야?"


def load_env(path: str) -> int:
    """`.env` 를 process 환경에 올린다. 이미 설정된 값은 덮어쓰지 않는다."""
    if not os.path.exists(path):
        print(f"✗ {path} 없음 — 이 파일에 LLM_MODEL 이 있어야 합니다.")
        return 0

    loaded = 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
                loaded += 1
    return loaded


def main() -> int:
    if not os.path.isdir("analyzer"):
        print("✗ 레포 루트에서 실행해 주세요 (analyzer 폴더가 보이는 곳).")
        return 1

    print(f"1) {ENV_PATH} 읽는 중…")
    load_env(ENV_PATH)

    model = os.environ.get("LLM_MODEL", "")
    print(f"   LLM_MODEL      = {model or '★ 비어 있음'}")

    # 모델 접두어가 어느 키를 쓰는지 정한다. 아무 키나 있으면 통과시키면
    # 엉뚱한 키를 보고 "설정됨"이라고 안심하게 된다.
    provider_keys = {
        "gemini": "GEMINI_API_KEY",
        "openai": "OPENAI_API_KEY",
        "anthropic": "ANTHROPIC_API_KEY",
        "bedrock": "AWS_ACCESS_KEY_ID",
        "vertex_ai": "GOOGLE_APPLICATION_CREDENTIALS",
    }
    prefix = model.split("/", 1)[0] if "/" in model else ""
    needed = provider_keys.get(prefix)
    if needed:
        print(f"   {needed:<14} = {'설정됨' if os.environ.get(needed) else '★ 없음'}")
    elif model:
        print(f"   (키 이름을 알 수 없는 provider: {prefix or model})")

    print("\n2) 배선 확인…")
    try:
        from analyzer.ismsp import chat_generate as generate
    except ModuleNotFoundError as exc:
        print(f"   ✗ analyzer 를 임포트하지 못했습니다: {exc}")
        print("     → 레포 루트에서 실행하고 있는지 확인하세요.")
        return 1

    if not generate.llm_configured():
        print("   ✗ LLM_MODEL 이 비어 있습니다.")
        return 1

    try:
        import litellm                                     # noqa: F401
    except Exception as exc:                               # noqa: BLE001
        print(f"   ✗ litellm 임포트 실패: {exc!r}")
        print("     → pip install -r requirements.txt")
        return 1

    provider, judge = generate.build_llm()
    if provider is None:
        print("   ✗ provider 를 만들지 못했습니다.")
        return 1
    print("   ✓ provider · judge 준비됨")

    print(f"\n3) 실제 질문 1건 던지는 중 — \"{QUESTION}\"")
    from analyzer.ismsp.chat_worker import Worker

    worker = Worker(provider=provider, judge=judge)
    turn = worker.handle({
        "id": "check",
        "question": QUESTION,
        "analysisId": "check",
        "analysis": ANALYSIS,
    })

    if not turn.get("ok"):
        print(f"   ✗ 실패: {turn.get('error')} — {turn.get('detail')}")
        return 1

    result = turn["result"]
    trust = result.get("trust") or {}

    print("\n── 결과 ──────────────────────────────")
    print(f"상태        {result.get('status')}")
    print(f"사다리      {' → '.join(result.get('ladder') or [])}")
    print(f"문장 수     {len(result.get('claims') or [])}")
    print(f"근거 수     {len(result.get('sources') or [])}")
    print(f"소요        {result.get('latencyMs')}ms")
    print(f"hr          {trust.get('hr')}   ← 0 이면 지어낸 문장이 없었다는 뜻")
    print(f"degraded    {trust.get('degraded')}")
    print("\n답변:")
    print("  " + (result.get("answer") or "(없음)").replace("\n", "\n  "))

    hr = float(trust.get("hr") or 0)
    print("\n── 판정 ──────────────────────────────")
    if hr == 0:
        print("✓ 정상. LLM 이 붙었고 근거 밖의 문장을 만들지 않았습니다.")
    else:
        print(f"△ LLM 은 붙었으나 문장 {hr:.0%} 가 검증에서 제거됐습니다.")
        print("  답변 자체는 안전합니다(제거된 문장은 나가지 않음).")
        print("  이 수치가 계속 높으면 프롬프트를 조여야 합니다.")

    dropped = [
        c for c in (result.get("claims") or [])
        if not (c.get("evidenceIds") or []) and c.get("kind") in ("FACT", "ABSENCE")
    ]
    if dropped:
        print(f"  ⚠ 근거 없는 사실 문장이 {len(dropped)}건 남아 있습니다(버그 신호).")
        print(json.dumps(dropped, ensure_ascii=False, indent=2)[:500])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
