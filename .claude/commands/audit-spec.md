---
description: 설계서 절과 코드를 대조해 구현 커버리지 감사 후 COVERAGE 갱신 제안
argument-hint: "<설계서 절 예: 3.3>"
allowed-tools: "Read, Grep, Glob, Bash(git diff:*)"
---

설계서 $ARGUMENTS 절의 구현 커버리지를 감사한다.

spec-auditor 서브에이전트를 호출해:
1. 해당 절의 요구사항을 설계 문서에서 빠짐없이 분해하고,
2. 실제 코드(apps/api·apps/web·analyzer·계약)와 실측 대조해 ✅/🔶/❌ 판정,
3. 근거와 누락을 표로 보고.

그다음 `docs/COVERAGE.md`의 해당 행들을 감사 결과로 갱신하라(상태·비고). 하드코딩·절대규칙 위반이 발견되면 우선 경고한다.
