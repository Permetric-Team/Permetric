# 설계 커버리지 — 설계서 대비 구현 현황(살아있는 문서)

> 이 문서는 "설계 100% 대비 지금 어디까지 왔나"의 단일 지도다.
> **매 단계 후 `/audit-spec <절>`(spec-auditor)로 코드와 실측 대조해 갱신**한다 — 기억에 의존하지 않는다.
> 범례: ✅ 구현 · 🔶 부분 · ❌ 미구현 · ⛔ 범위 밖/후순위
> 최종 갱신: 결과 화면 3종(3.4 위협상세·3.5 근거·3.6 SPG 그래프) 구현 시점.

## 클라이언트 화면 (docs/05_화면설계서.md)
| 절 | 기능 | 상태 | 비고 |
|---|---|---|---|
| 3.1 | 로그인(OAuth·App설치·BFF세션·CSRF) | ✅ | OAuth 로그인·세션·CSRF·dev bypass·App install/callback |
| 3.2 | 레포 선택 | ✅ | 목록·검색·브랜치·isAnalyzable·App설치(세션 기반, 하드코딩 없음) |
| 3.2 | CloudTrail 동의·업로드 | ✅ | ConsentPanel+LogUploader(presigned 3단계), 로컬 StorageProvider |
| 3.2 | 다중 IaC 루트 선택 UI | ✅ | useIacRoots→GET /iac-roots, 단일 자동선택·다중 드롭다운·미지원 표시(repos.tsx) |
| 3.3 | 분석 진행(SSE 단계·로그·경고) | ✅ | stage/log/warning/evidence/done/error, D-17 사전검증 |
| 3.3 | FAILED(failedReason·재시도) | ✅ | CLONE_FAILED/SIZE_LIMIT/TOKEN_EXPIRED |
| 3.3 | 취소(커스텀 모달) | ✅ | DELETE /v1/analyses/:id(spawn SIGTERM·CANCELED)+진행화면 취소 버튼·ConfirmModal |
| 3.3 | LOG_INGEST 단계 | ✅ | RUNTIME 모드에서 진행화면에 'CloudTrail 로그 주입' 단계 표시(mode 기반 조건부) |
| 3.3.1 | 화면↔API 필드 매핑(D-17) | ✅ | 계약 정합 |
| 3.4 | 위협 상세(목록·티어·읽기전용권장·decisionTrace) | ✅ | 소스 코드뷰+트리아지(none/reviewed/snoozed/dismissed, PATCH triage) 완비 |
| 3.5 | 분석 근거(2-plane·표준근거·설명·증명체인·권장·티어근거) | ✅ | 인용 배지·소스 타입 필터·관련도·검증(증명) 배지 반영. SSE 증분부착만 백로그 |
| 3.6 | 최소권한 SPG 그래프(Cytoscape·노드클릭·초크포인트·범례·decisionTrace) | ✅ | 엣지 팝오버·초크포인트 랭킹·공격 경로 리스트뷰·공식 AWS 아이콘 완비 |
| 3.7 | 미사용 권한(CloudTrail) | ✅ | 엔진 인벤토리+usage diff·서버 파이프라인·UsageTable/LockedCard. 라이브 E2E는 사용자 머신 |
| 3.8 | 재선택 / 프로필 | ✅ | 프로필(profile.tsx)·결과화면 '다른 레포 분석' 재선택 모달·ConfirmModal 구현 |
| 3.9 | 수집 매니페스트 패널 | ✅ | 계약형 manifest(엔진)+GET .../manifest(BFF)+패널(웹). 시크릿 마스킹·미지원 노출 |
| 4 | 상태 아키텍처(TanStack·Zustand·생성타입) | ✅ | |
| 6 | 브랜딩(AWS 공식 아이콘·Octocat) | ✅ | 공식 Invertocat(헤더)+공식 AWS Architecture Icons 13종(public/aws/, 그래프 서비스 노드 렌더). 미지원 서비스는 브랜드색 폴백 |
| 7.1 | 빈/클린 결과 상태 | ✅ | 위협/그래프/미사용/근거 각 빈·클린 상태 표시 |
| 7.1.1 | 신선도 배너 | ❌ | 웹훅(F-2) 필요 |
| 7.2 | 세션 재개·복구 | ✅ | SQLite 세션 영속화로 재시작·하드리로드 후 로그인·결과화면 복원 |
| 7.4 | 그래프 범례·전역 오류 | ✅ | 범례·로드오류·클린 가드+앱 전역 ErrorBoundary(error-boundary.tsx) |

## 엔진·백엔드·공유 (docs/09·03·04·07·ADR)
| 항목 | 상태 | 비고 |
|---|---|---|
| 결정론 판정 엔진(core) | ✅ | FP=0/FN=0·재현성·pytest 12 |
| 근거 부착(evidence 정적 KB) | ✅ | LLM 설명은 🔶(확장 지점, 현재 KB) |
| 독립 검사기(SMT, D-24) | ❌ | "독립 검증됨" 배지 실체 |
| 계약(OpenAPI 단일원천) | ✅ | |
| 서버↔analyzer 브리지(spawn·SSE) | ✅ | 3.3 |
| 분석 이력 영속화(Phase1-1) | ✅ | SQLite(better-sqlite3) 완료·종료 분석 저장+부팅 복원. 미설치 시 인메모리 무중단 폴백 |
| CloudTrail 미사용권한(엔진) | ✅ | evidence/usage.py: 인벤토리−사용도, 접미사 매칭·프로비넌스 |
| role 실제 연동(3-2) | ✅ | ADMIN_GITHUB_LOGINS allowlist·DEFAULT_ROLE 환경변수(하드코딩 제거) |
| 회원탈퇴(3-3) | ✅ | DELETE /v1/users/me: 분석 이력 파기+세션 무효화 |
| AWS 배포(docs/08) | ❌ | |

## 하네스(규율) — 참고
계약·결정론·보안·하드코딩 금지 게이트는 하네스가 강제. 위 표는 "기능 완성도"이지 하네스 게이트가 아님(구분).

## 결과 화면 세부 백로그(3.4~3.6 잔여)
- [ ] 위협 상세 소스 코드뷰·취약 라인 강조 + 트리아지(검토/보류/무시, PATCH triage) — 엔진 파일:라인 필요
- [ ] 근거: 인용 배지(코드라인 딥링크)·CONFIRMED/POTENTIAL 필터·기법별 그룹화
- [ ] 독립 검증 배지(D-24, SMT 검사기) — 엔진 백로그
- [ ] 그래프: 엣지 클릭 justification 팝오버·초크포인트 랭킹 패널(D-20)·경로 리스트 뷰
- [ ] Cytoscape npm 정식 설치(현재 프로토타입 번들 `public/cytoscape-bundle.js` 재사용)

## D-27 다중소스 사용도 오버레이 (v2)
| 항목 | 상태 | 비고 |
|---|---|---|
| Access Advisor 파서 | ✅ | RECENCY, get-service-last-accessed-details |
| Access Analyzer 파서 | ✅ | PRESENCE, unused findings(UnusedPermission/UnusedIAMRole) |
| 소스별 등급(빈도/최근성/존재) | ✅ | asOf 입력화(결정론) |
| 위험×사용 융합(removalPriority) | ✅ | CRITICAL_REMOVE=미사용+CONFIRMED위험 |
| 커버리지 매니페스트 | ✅ | matched/unmatched(판정유보) |
| UI(소스선택·확장표·배너) | ✅ | 라이브 E2E는 사용자 머신 |
