# analyzer — Python 결정론 판정 엔진

## 계층과 불변식
- `core/` — 결정론 판정. **순수 함수형**. 외부 네트워크·LLM·`random`·현재시각 **금지**.
  - `ingestion/` Terraform 수집(allowlist·tfstate 배제) · `spg/` SPG 빌더
  - `simulator/` 심볼릭 액션 매칭·3치 조건 · `detection/` 규칙·카탈로그·도달성·증명객체
- `evidence/` — 정적 KB 근거·설명·권장 부착. **판정에 개입 금지**.
- `core`는 `evidence`를 import할 수 없다(import-linter로 강제).

## 판정 규율 (0/0)
- CONFIRMED = 증명된 것만(전 체크 통과·미해결 없음). 판정 불가(조건·NotAction·NotPrincipal·교차계정) → **POTENTIAL 강등**.
- 카탈로그·평가 규칙은 **버전 핀 고정**(재현성).

## 명령 (레포 루트에서)
- 분석: `python -m analyzer <레포> --name NAME -o out.json`
- 테스트: `python -m pytest -q` · 결정론: `bash scripts/checks/check-determinism.sh analyzer/core`
- 의존성 계약: `lint-imports` (core↛evidence)

## 구현 상태
- ✅ 탐지 8종: ADMIN-WILDCARD·SERVICE-ADMIN·PRIVESC-PASSROLE·PRIVESC-POLICY·CRED-THEFT·TRUST-PUBLIC·REACH-ASSUME-ADMIN·S3-PUBLIC.
- 🔜 다음: CloudTrail 미사용권한, 독립 검사기(SMT), evidence의 LLM 설명(현재 KB), 파일:라인 매핑.

## 금지
- `core/**`에서 `import random`·`datetime.now`·`time.time()`·`requests`/네트워크·LLM SDK·`evidence` import.
- 참조 문서: `docs/09_그래프구축_시각화_알고리즘설계서.md`(§2~4 판정·§5 시각화), `docs/07_테스트검증계획서_WBS.md`.