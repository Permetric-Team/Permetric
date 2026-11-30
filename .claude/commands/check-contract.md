---
description: 서버↔클라이언트 계약 정합 검사 (OpenAPI 단일원천·enum·2-plane·열화)
argument-hint: "[변경 요약(선택)]"
allowed-tools: "Read, Grep, Glob, Bash(pnpm --filter @iacsec/contracts run test:*), Bash(git diff:*)"
---

계약 정합을 검사한다. 대상: $ARGUMENTS

contract-guardian 서브에이전트로 다음을 확인하라:
1. openapi.yaml 단일 원천 + web 타입 재생성(수동 하드코딩 없음).
2. 새 enum(tier·decisionTrace.*·verification·error.code 등) 레지스트리 등재.
3. 판단근거 필드(justification·decisionTrace·tierBasis·verification·provenance) 서버 출력 ↔ 화면 소비 1:1.
4. 열화 200 계약 + null 규약 + 2-plane 증분 규약.

계약 테스트 결과도 참고:
!`pnpm --filter @iacsec/contracts run test 2>&1 | tail -20`

불일치 목록과 통과/실패를 보고하라.
