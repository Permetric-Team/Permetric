---
description: 판정 엔진 종합 검증 — 결정론·하네스·독립검증 게이트
argument-hint: "[변경 요약(선택)]"
allowed-tools: "Read, Grep, Glob, Bash(pytest:*), Bash(make:*), Bash(python:*)"
---

판정 엔진 변경을 종합 검증한다. 대상: $ARGUMENTS

다음을 순서대로 수행하고, 3개 게이트를 모두 통과하는지 보고하라.

1. 결정론 감사: determinism-auditor 서브에이전트로 `analyzer/core/**` 를 검사.
2. 검증 하네스: engine-verifier 서브에이전트로 양성·음성·JD 정합성·독립 검사기 게이트 실행.
3. 재현성 스팟체크: 동일 입력을 2회 분석해 그래프/증명 객체 해시가 일치하는지 확인.

## 판정
- 세 게이트(결정론 · 하네스 · 재현성)가 모두 통과해야 "머지 가능". 하나라도 실패면 실패 항목과 원인을 정리.
