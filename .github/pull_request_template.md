<!-- 커밋은 Conventional Commits, PR 병합 전 아래 3개 게이트가 CI에서 green이어야 함 -->

## 변경 요약
<!-- 무엇을·왜. 관련 결정(D-xx)·문서 링크 -->

## 3개 게이트 (해당 항목 체크)
- [ ] **결정론** — `analyzer/core`는 순수 함수형(비결정·네트워크·LLM·evidence import 없음). `make check` 통과.
- [ ] **계약** — API·화면 변경은 `packages/contracts/openapi.yaml` 먼저 수정 → 타입 재생성 diff 없음.
- [ ] **보안(D-26)** — 시크릿 무보존, 웹훅 서명·리플레이, 샌드박스, 최소권한. 해당 시 `/review-security` 확인.

## 판정 규율 확인(엔진 변경 시)
- [ ] CONFIRMED = 증명된 것만. 판정 불가는 POTENTIAL 강등(FP·FN 동시 차단).
- [ ] 양성·음성·정합성 픽스처 추가/갱신, `make harness` 통과.

## 비고
<!-- 자동 코드수정·PR 기능은 추가 금지(D-13). 스크린샷·재현 절차 등 -->
