---
description: 보안 하드닝 리뷰 (D-26) — 샌드박스·웹훅·시크릿·인증·공급망
argument-hint: "[리뷰 대상 경로/PR(선택)]"
allowed-tools: "Read, Grep, Glob, Bash(git diff:*), Bash(npm audit:*), Bash(pip-audit:*)"
---

보안 하드닝 규칙에 대조해 변경분을 리뷰한다. 대상: $ARGUMENTS

현재 변경 요약:
!`git diff --stat HEAD`

security-reviewer 서브에이전트를 사용해 D-26 체크리스트(plan 샌드박스·웹훅 서명/리플레이/레이트·시크릿 무보존·BFF 세션/CSRF·최소권한·공급망 SCA·자동수정 금지)를 점검하고,
위반을 심각도별로(Critical/High/Medium) 파일:라인·근거·수정 방향과 함께 보고하라. 통과 항목도 명시.
