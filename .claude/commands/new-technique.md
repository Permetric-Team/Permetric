---
description: 신규 권한 상승 기법을 결정론 규칙+KB+픽스처로 추가 (0/0 커버리지 확장)
argument-hint: "<기법 ID/이름 예: RHINO-IAM-25>"
allowed-tools: "Read, Grep, Glob, Edit, Write, Bash(pytest:*)"
---

신규 권한 상승 기법 "$ARGUMENTS" 를 우리 아키텍처 규율대로 추가한다. 이는 판정이 아니라 **규칙 추가**다(모델 재학습 아님).

순서:
1. **탐지 룰(코딩)**: `analyzer/core/spg/` 에 능력 엣지 성립 술어를 불리언 규칙으로 추가. 필요한 액션 집합·전제 권한 명시. justification 부착.
2. **KB(색인)**: `evidence/kb/` 에 기법 ID를 키로 문서(서술·완화책·CIS/Well-Architected 매핑) 추가. 임베딩 재생성.
3. **검증 코퍼스(측정)**: 양성 픽스처(반드시 탐지)와 음성 픽스처(반드시 미탐지)를 `tests/harness/` 에 추가.
4. **정합성**: 미결 조건·NotPrincipal·교차계정 변형이 POTENTIAL로 강등되는 픽스처(JD 계열)도 추가.
5. `pytest tests/harness` 로 회귀 통과 확인. 차등 검증(PMapper/Cloudsplaining/SMT)과 대조.

주의: 판정 로직에 LLM/RAG를 절대 넣지 말 것. 규칙은 결정론적 술어로만.
