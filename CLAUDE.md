# Permetric — IaC 보안 분석 자동화 플랫폼 · 프로젝트 메모리

## 제품 한 줄 정의
GitHub 레포의 Terraform(IaC) 코드를 **결정론 그래프 엔진**으로 분석해 IAM 권한 위험을 *증명*하고,
GraphRAG가 표준 근거·한국어 설명을 *부착*해 대시보드로 보여준다. 자동 코드 수정·PR은 하지 않는다(읽기 전용 권장 조치만).

## 절대 규칙 (위반 금지)
- **판정 = 결정론 엔진**. RAG/LLM은 근거·설명·권장에만 관여하고 **판정에 절대 개입하지 않는다**. (핵심 0/0 전제)
- `analyzer/core/**` 는 **순수 함수형**이다. 외부 네트워크·LLM 호출 금지, `random`·현재시각·비결정 소스 사용 금지(재현성).
- 시크릿·상태 파일은 **읽지도 저장하지도 않는다**: `*.tfstate`, `.env*`, 키 파일. tfvars 값은 메모리에만.
- 계약(`packages/contracts/openapi.yaml`)이 **단일 진실 원천**. API·화면 변경은 계약을 먼저 바꾸고 타입을 재생성한다.
- CONFIRMED는 **증명된 것만**. 판정 불가(미결 조건·NotPrincipal·교차계정)는 CONFIRMED 금지 → POTENTIAL.

## 레이아웃 (현재 = 플랫 단일 레포)
구현됨:
- `analyzer/` — Python 결정론 판정 엔진. `core/`(순수 판정) + `evidence/`(정적 KB 부착).
- `dashboard/` — 리포트 JSON을 소비하는 정적 시각화(Cytoscape). React 이식 출발점.
- `test-repos/` — 취약/정상 Terraform 픽스처. `ext-repos/` — 실제 외부 레포(분석 대상).
- `reports/` `dashboards/` — 생성물.

앞으로 구축(화면 설계서 순서):
- `packages/contracts/openapi.yaml` — 계약 단일 원천(먼저 확정).
- `api/`(또는 apps/api) — BFF 서버(GitHub App 로그인·세션·SSE).
- `web/`(또는 apps/web) — React 클라이언트(로그인→레포선택→위협상세/근거/그래프).

## 명령 (현재 구현 기준, 레포 루트에서)
- 설치: `pip install -r requirements.txt`
- 단일 분석: `python -m analyzer <레포경로> --name NAME -o out.json`
- 전체 데모: `python run_all.py` → `dashboards/*.html`
- 테스트: `python -m pytest -q` (결정론·soundness FP=0·completeness FN=0)
- 게이트: `make check`(보안·결정론) · `make harness`(+테스트)
- 결정론 검사: `bash scripts/checks/check-determinism.sh analyzer/core`

## 컨벤션
- 커밋: Conventional Commits. `feat(scope): ...` / `fix(...)` / `security(...)`.
- 식별자·주석은 영어, 사용자 대면 문자열·문서는 한국어.
- TS strict, default export 금지. Python은 ruff+mypy(strict).
- 의존성 방향 강제: `core` → `evidence` import 금지(import-linter). `web` → `api` 직접 import 금지(계약 타입만).

## 작업 방식(권장 루프)
1. 다중 파일·비자명 변경은 **Plan 모드**로 먼저 설계 → 계획을 검토·주석.
2. 구현 → 저장 시 훅이 자동 린트/포맷.
3. 완료 후 검증 서브에이전트 호출: `/verify-engine`(엔진), `/review-security`(D-26), `/check-contract`(계약).
4. 결정론·계약·보안 3개 게이트를 통과해야 커밋.
5. **단계 완료 시 `/audit-spec <절>`로 설계서와 코드를 실측 대조하고 `docs/COVERAGE.md`를 갱신**한다(설계 100% 대비 현황을 항상 최신으로 — 기억에 의존 금지).

## 설계 문서 참조
아키텍처 결정(D-01~D-26)은 설계 문서 세트 참조. 특히 판정 정합성=ALGO 3.6, 독립검증=ALGO 4.1, 보안=ARCH 6장·ADR D-26.
@docs/DESIGN_INDEX.md
