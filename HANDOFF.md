# 핸드오프 — VS Code / Claude Code 이어받기 (플랫 레포)

이 폴더에는 **하네스(CLAUDE.md·.claude/·scripts·docs) + 판정 엔진(analyzer/) + 설계 문서(docs/)**가 함께 있다.
VS Code에서 이 폴더를 열고 Claude Code를 실행하면 루트 `CLAUDE.md`와 `.claude/`가 자동 로드되어
같은 규율·가드레일로 이어서 개발한다.

## 0. 동작 확인
```bash
pip install -r requirements.txt
python -m pytest -q                                  # 판정 엔진 테스트
python run_all.py                                    # test-repos 분석 → dashboards/*.html
make check                                           # 보안·결정론 게이트
```
Claude Code 로컬 게이트: `make hooks`(pre-commit + commit-msg 설치).

## 1. 지금까지 구현된 것
- `analyzer/core/` — 결정론 판정 엔진(ingestion·spg·simulator·detection). FP=0/FN=0·재현성 검증.
- `analyzer/evidence/` — 정적 KB 근거 부착(판정 불변).
- `dashboard/` — 정적 시각화(Cytoscape·2-plane·decisionTrace). React 이식 출발점.
- `test-repos/` 픽스처 6종, `ext-repos/` 실제 외부 레포.

## 2. 다음 작업 = 클라이언트 (화면 설계서 docs/05 기준, 우선순위)
각 단계는 결정론·계약·보안 3게이트 통과 후 커밋(CLAUDE.md 규율).
1. **계약** `packages/contracts/openapi.yaml` — 엔진 리포트 스키마(`analyzer/report.py` iacsec.report/v1) + API 명세서(docs/03) 정합.
2. **BFF 서버** `api/`(NestJS) — GitHub App 로그인·httpOnly 세션·CSRF·레포목록·분석요청·SSE.
3. **React 클라이언트** `web/` — 로그인(3.1)→레포선택+CloudTrail동의(3.2)→분석진행 SSE(3.3)→위협상세(3.4)·근거(3.5)·SPG그래프(3.6). 그래프·근거는 `dashboard/` 로직 이식.
4. **위협 상세 코드뷰(3.4)** — finding을 파일:라인 매핑(현재 주체 단위).
5. **수집 매니페스트 패널(3.9)** — 엔진이 이미 `ingestion_manifest` 생성 → 렌더만.
6. **CloudTrail(옵션 3.7)** — 동의·수집·미사용권한. STATIC은 잠금 카드.
7. **마감** — AWS 공식 아이콘·Octocat(6장), 신선도 배너(7.1.1), 배포(docs/08).

## 3. 절대 규율 (CLAUDE.md)
판정=결정론(RAG는 부착만) / core 순수함수 / 시크릿·tfstate 무보존 / 자동수정·PR 없음 / 계약 단일원천 / CONFIRMED는 증명된 것만.

## 4. 명령
- `/verify-engine` `/review-security` `/check-contract` — 검증 서브에이전트
- `make check`·`make harness` — 게이트 / `bash scripts/checks/check-determinism.sh analyzer/core`

첫 지시 예: **"docs/05 화면설계서 순서대로 클라이언트를 개발하자. 먼저 packages/contracts/openapi.yaml을
analyzer/report.py 스키마와 docs/03 API명세서에 맞춰 작성하고, 그다음 GitHub App 로그인부터. CLAUDE.md 3게이트 지키면서."**

## 백로그(추적) — 하네스 게이트 아님, 구현 시 처리
> 이 항목들은 "하네스 엔지니어링(규율·게이트)" 대상이 아니라 **제품 구현 백로그**다.
> 하네스는 결정론·계약·보안 규율을 강제하지만, 아래는 기능 완성 시 처리할 TODO다.
- [ ] **역할(role) 부여**: 현재 모든 세션이 `role:'ADMIN'` 고정(auth.service.createSession). 멀티유저 시 GitHub 조직 멤버십/정책 기반으로 부여하도록 교체. (캡스톤 단일 사용자면 후순위)
- [ ] **세션 스토어 영속화**: 현재 인메모리(memory-session.store) → 운영 전 Redis 등으로 교체. `SessionStore` 인터페이스는 이미 추상화돼 있어 구현체만 추가하면 됨.

## 3.3 이후 남은 항목(설계서 대조 기준)
- [ ] **취소(커스텀 확인 모달)**: 계약에 분석 취소 엔드포인트가 없음. `DELETE /v1/analyses/{id}` + spawn abort(AbortController) 추가 필요.
- [ ] **LOG_INGEST 단계**: RUNTIME_ENHANCED(CloudTrail) 모드 전용. STATIC엔 미표시(설계상 조건부). CloudTrail 구현(3.7) 시 추가.
- [ ] **결과 화면(3.4 위협상세·3.5 근거·3.6 SPG 그래프)**: 3.3 완료 후 다음 단계. 현재는 완료 시 요약만 표시.
- [ ] **파일:라인 매핑**: finding이 주체(principal) 단위 → listFindings.file=principal. 엔진이 소스 라인 매핑을 내야 함(백로그).
