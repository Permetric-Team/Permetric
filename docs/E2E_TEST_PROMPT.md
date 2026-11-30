# 로컬 E2E 통합 테스트 지시 (3.1~3.6 핵심 해피패스 실측)

## 목표
결과 화면 3종(3.4/3.5/3.6)까지 구현이 끝나 **로그인 → 레포선택 → 분석실행(SSE) → 결과 3탭**
전 구간이 처음으로 끝에서 끝까지 연결됐다. 이 코어 경로를 유엘 컴퓨터에서 **실제로 한 바퀴 돌려**
배선 결함을 지금 잡는 것이 이번 작업이다. 나한테 매 단계 허가받지 말고, 결함을 발견하면
CLAUDE.md 3게이트(결정론·계약·보안)를 지키며 고치고 재검증한 뒤, 끝나면 절별 결과를 보고해.

## 0. 사전 점검 (없으면 세팅)
1. 버전: `node -v`(≥20), `npm -v`, `python --version`(analyzer용).
2. analyzer 의존성: `python -c "import hcl2"` 성공해야 함. 실패하면 레포 루트에서
   `pip install -r requirements.txt` (또는 analyzer가 쓰는 requirements) 설치.
3. JS 의존성: 레포 루트에서 `npm install` → `npm run generate:types`(계약 타입 생성) 순서로.
4. 타입·게이트 사전 통과 확인(외부 자격증명 불필요):
   - `npm run type-check`  (api·web 모두 0 에러여야 함)
   - `bash scripts/checks/check-determinism.sh analyzer/core`  (✅ 통과)
   - 있으면 `make check`

## 1. 환경변수 (`apps/api/.env` 생성; `.env.example` 기준)
```
NODE_ENV=development
PORT=8080
CLIENT_URL=http://localhost:5173
SESSION_SECRET=<32자 이상 무작위 문자열>
SESSION_TTL_SECONDS=86400
DEV_BYPASS_AUTH=true            # A단계(스모크)에서 true, B단계(실측)에서 빈값/false
GITHUB_OAUTH_CLIENT_ID=<GitHub App의 OAuth Client ID>
GITHUB_OAUTH_CLIENT_SECRET=<OAuth Client Secret>
GITHUB_OAUTH_CALLBACK_URL=http://localhost:8080/v1/auth/github/callback
GITHUB_APP_ID=<App ID>
GITHUB_APP_SLUG=<App slug (설치 URL용)>
GITHUB_APP_PRIVATE_KEY=<App .pem 개인키>
PYTHON_BIN=python              # hcl2가 설치된 파이썬 실행명(또는 절대경로)
ANALYZER_ROOT=<레포 루트의 절대경로 또는 analyzer 상위 경로>
```
- `GITHUB_APP_PRIVATE_KEY`는 여러 줄 PEM이다. `github.service.ts`의 `buildAppJwt()`가
  키를 어떻게 읽는지(개행 `\n` 이스케이프 vs 파일경로) 먼저 확인하고, 그 형식에 맞춰 넣어라.
  형식이 안 맞으면 JWT 서명에서 바로 실패하니 여기서 검증할 것.

## 2. 서버 기동
- 레포 루트에서 `npm run dev` (api:8080 + web:5173 동시 기동).
- 확인: 콘솔에 `API server listening on port 8080`, 웹은 http://localhost:5173.
- 헬스 체크: `curl -i http://localhost:8080/v1/auth/session` 가 401/200 형태로 응답하면 서버 정상.

## 3. A단계 — 스모크(외부 자격증명 없이 최대한)
목적: 인증 외의 배선(라우팅·SSE·결과 렌더)이 살아있는지 먼저 싸게 확인.
- `DEV_BYPASS_AUTH=true`로 `GET /v1/auth/dev` 우회 로그인 → `/auth/return` → `/repos` 진입 확인.
- 레포 목록은 App 설치가 없으면 비어 있는 게 정상(하드코딩 없음의 방증). 여기까지 라우팅·세션 OK면 A단계 통과.
- 만약 GitHub App 등록이 아직 부담이면: 알려진 리포트 JSON(reports/ 중 finding 있는 것,
  예: cg-rds_snapshot.json)을 분석 결과에 주입할 임시 fixture 경로를 제안해 3.4~3.6 결과
  렌더만 먼저 실측하는 방법도 검토해라(단, 임시코드는 커밋 금지·게이트 우회 금지, 검증 후 되돌릴 것).

## 4. B단계 — 실측(실제 GitHub App)
1. GitHub App 등록: Setup/콜백 URL = `http://localhost:8080/v1/auth/github/app/callback`,
   OAuth 콜백 = `http://localhost:8080/v1/auth/github/callback`. 권한: 레포 Contents 읽기(읽기전용).
2. `DEV_BYPASS_AUTH`를 비우고 서버 재기동.
3. 브라우저 실측(Chrome/Playwright MCP가 있으면 자동 캡처, 없으면 수동):
   - **3.1 로그인**: `/login` → GitHub 인증 → `/auth/return` → `GET /v1/auth/session`이 본인 `githubLogin` 반환.
   - **3.2 레포선택**: `/repos`에 **로그인한 본인 계정의 설치된 레포만** 표시(특정인 고정 아님).
     브랜치 선택 동작, App 미설치 시 설치 안내 링크(`/v1/auth/github/app/install`) 노출.
   - **3.3 분석실행**: "이 레포 분석(STATIC)" → `/analyzing/:id`, SSE 5단계
     (FETCHING→PARSING→GRAPH_BUILD→DETECTION→EVIDENCE) 진행바·로그, 완료 시 "결과 보기 →".
     실패 시 failedReason + 재시도/레포선택 노출 확인.
   - **3.4 위협상세**(`/analysis/:id/threats`): 좌측 목록 **CONFIRMED 우선 정렬**,
     tier/severity 배지, 우측 decisionTrace 체크리스트, 권장조치 **읽기전용** + "코드 자동 수정 안 함" 문구.
   - **3.5 근거**(`/evidence`): 기법별 근거 카드 5섹션(표준근거 sources / 한국어 XAI 설명 /
     증명체인 decisionTrace / 권장조치 / 티어근거 provenance).
   - **3.6 그래프**(`/graph`): Cytoscape 렌더, severity별 노드색·choke 링·ESCALATES_TO/CAN_ASSUME
     엣지 스타일·POTENTIAL 점선, 노드 탭 → 우측 근거 패널, 응답에 `integrityHash` 존재.

## 5. 0/0 불변식 스팟 체크
- CONFIRMED는 증명된 것만(미해결 조건·NotPrincipal·교차계정은 POTENTIAL 강등)인지 표본 확인.
- 시크릿·`*.tfstate`가 어디에도 저장되지 않는지(로그·임시파일 포함) 확인.

## 6. 결함 발견 시 (수정 루프)
- 각 결함마다: CLAUDE.md 3게이트 지키며 수정 → 재현 케이스로 재검증 → `docs/COVERAGE.md` 갱신
  → 해당 절 `/audit-spec 3.x`로 설계서 대조. 계약 변경이 필요하면 `openapi.yaml` 먼저 수정 후 타입 재생성.

## 7. 보고 형식
절(3.1~3.6)별 **pass/fail**을 근거(스크린샷 또는 콘솔/네트워크 로그)와 함께, 발견·수정한 결함 목록,
남은 이슈(백로그 편입분)를 정리해서 보고. 끝나면 3.7(CloudTrail)로 넘어갈지 나한테 확인.
