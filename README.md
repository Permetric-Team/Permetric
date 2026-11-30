# Permetric

**Terraform 기반 AWS IAM 보안 점검 플랫폼**

종단형 PBL 프로젝트 · A-I-AM

Permetric은 GitHub 저장소의 Terraform 코드를 배포 전에 분석하여 AWS IAM 권한 위험을 식별하고, 권한 상승 경로와 조치 우선순위를 시각화하는 보안 점검 플랫폼입니다. 정적 분석 결과와 권한 사용 기록을 연계하여 최소 권한 적용을 지원하며, ISMS-P 점검 보고서 및 근거 기반 AI 질의응답을 제공합니다.

## 1. 개발 배경

클라우드 환경에서는 개별 IAM 권한이 정상적인 업무 목적으로 부여되었더라도, 여러 권한의 조합이나 역할 위임 관계에 의해 의도하지 않은 권한 상승 위험이 발생할 수 있습니다. 개별 설정의 점검만으로는 이러한 관계를 파악하기 어려울 수 있습니다.

Permetric은 다음 문제를 해결하는 데 중점을 두었습니다.

- 배포 전 Terraform 코드에서 IAM 권한 조합 및 역할 위임 위험 식별
- 위험 발생 근거와 권한 상승 경로의 시각화
- 권한 사용 기록에 기반한 최소 권한 적용 및 조치 우선순위 제시
- 기술적 분석 결과를 ISMS-P 점검과 연계하여 보안 담당자의 업무 지원

## 2. 주요 기능

| 기능 | 설명 |
| --- | --- |
| GitHub 연동 | 저장소·브랜치·Terraform 루트를 선택하여 읽기 전용으로 분석 |
| IAM 위험 탐지 | 결정론적 규칙 기반으로 과다 권한, 권한 조합, 역할 위임 등 분석 |
| 위협 상세 및 분석 근거 | 심각도, 판정 티어, 코드 위치, 판정 근거(decisionTrace), 조치 권고 제공 |
| 권한 그래프 및 차단 지점 | IAM 주체와 정책의 관계, 지원되는 권한 상승 경로 및 차단 효과 시각화 |
| 미사용 권한 분석 | 사용 기록과 권한 인벤토리를 비교하고 위험도를 결합하여 조치 우선순위 제공 |
| ISMS-P 점검 보고서 | 통제항목별 분석 결과, 판정 사유, 수동 점검 사항 및 필요 증적 제공 |
| AI 보안 어시스턴트 | 분석 결과와 관련 지식에 근거한 자연어 질의응답 및 수정 안내 |

자동 코드 수정, GitHub 커밋 및 Pull Request 생성은 수행하지 않습니다. 최종 조치 여부는 사용자가 결정합니다.

## 3. 시스템 아키텍처

```mermaid
flowchart LR
    GH[GitHub / Terraform] --> API[NestJS API]
    WEB[React 웹 대시보드] <-->|REST / SSE| API
    API --> CORE[Python 결정론적 분석 엔진]
    CORE --> REPORT[분석 결과 및 근거]
    LOG[권한 사용 기록] --> USAGE[사용도 분석]
    REPORT --> USAGE
    REPORT --> ISMS[ISMS-P 매퍼]
    USAGE --> ISMS
    REPORT --> RAG[RAG 질의응답]
    USAGE --> RAG
    ISMS --> RAG
    KB[정적 지식베이스] --> RAG
    REPORT --> API
    USAGE --> API
    ISMS --> API
    RAG --> API
```

위 그림은 주요 모듈과 데이터 흐름을 나타낸 개념도입니다.

| 계층 | 기술 및 역할 |
| --- | --- |
| Frontend | React, TypeScript, Vite, Cytoscape.js |
| Backend | NestJS, TypeScript, REST API, SSE |
| Analysis Engine | Python, python-hcl2, 규칙 기반 정책 분석 및 SPG 구축 |
| AI / RAG | Python, LiteLLM, Gemini 연동(선택), 근거 검색 및 검증 |
| Storage | SQLite 기반 세션 및 분석 이력 저장 |
| API Contract | OpenAPI, 공통 타입 정의 |

## 4. 핵심 분석 기술

### 4.1 결정론적 판정과 근거 분리

Terraform 파일 수집 및 정규화 → 정책·참조 관계 해석 → Security Property Graph(SPG) 구축 → 규칙 기반 위험 판정 및 도달성 분석 → 근거 부착 및 결과 생성 순서로 처리합니다.

판정 코어는 LLM과 분리되어 있으며, 동일한 입력과 분석 조건에서 일관된 결과를 생성하도록 설계했습니다. AI와 정적 지식베이스는 판정 결과의 설명을 지원하며 위험 티어나 심각도를 임의로 변경하지 않습니다.

| 판정 티어 | 의미 |
| --- | --- |
| `CONFIRMED` (확정) | 지원하는 정적 분석 모델에서 탐지 규칙의 조건이 확인된 위험 |
| `POTENTIAL` (검토) | 조건부 정책, 미해결 참조 등 추가 확인이 필요한 위험 |

확정 판정은 실제 AWS 환경에서 공격 성공이 검증되었다는 의미가 아닙니다.

### 4.2 탐지 규칙

| 규칙 ID | 분석 대상 |
| --- | --- |
| `ADMIN-WILDCARD` | 전체 관리자 와일드카드 권한 |
| `SERVICE-ADMIN` | 서비스 단위 전체 관리자 권한 |
| `PRIVESC-PASSROLE` | 역할 전달 및 서비스 생성 권한의 조합 위험 |
| `PRIVESC-POLICY` | 정책 변경 및 부착 권한에 따른 권한 상승 위험 |
| `CRED-THEFT` | 다른 IAM 사용자의 자격증명 생성 관련 위험 |
| `TRUST-PUBLIC` | 공개된 역할 신뢰정책 |
| `REACH-ASSUME-ADMIN` | AssumeRole 체인을 통한 관리자 역할 도달 위험 |
| `S3-PUBLIC` | S3 버킷 정책의 익명 공개 노출 |

### 4.3 권한 상승 경로 및 차단 지점

SPG를 이용하여 IAM 주체, 정책, 액션 및 대상 자원 간 관계를 표현합니다. 정책 조작, PassRole, AssumeRole 관련 finding과 실제 그래프 연결 관계를 바탕으로 지원되는 권한 상승 경로를 구성합니다.

- 기존 관리자 권한 보유 자체는 권한 상승 경로와 구분합니다.
- 확정·검토 경로를 함께 제공하고 중복 경로를 제거합니다.
- 분석 요약, 그래프, 차단 지점은 공통 경로 산출 기준을 사용합니다.
- 차단 효과는 시작 주체의 관련 능력 간선 집합을 통제할 때 차단되는 분석 경로 수를 의미합니다. 대표 간선 하나의 제거 효과와는 구분됩니다.

### 4.4 권한 사용도 분석

| 분석 모드 | 입력 및 기능 |
| --- | --- |
| `STATIC` | Terraform 코드 기반 권한 및 위험 분석 |
| `RUNTIME_ENHANCED` | 사용 기록을 추가하여 미사용 권한 분석 및 조치 권고 제공 |

CloudTrail, IAM Access Advisor 및 IAM Access Analyzer에서 얻은 사용 관련 데이터를 처리할 수 있으며, 자료의 종류에 따라 사용 빈도·최근성·미사용 여부를 해석합니다. 권한 인벤토리와 매칭된 관측 데이터를 위험 판정과 결합하여 조치 우선순위를 제공합니다.

미사용 판정은 관측 범위에 한정되며, 권한 제거 전 업무상 필요성과 기록의 충분성을 검토해야 합니다.

## 5. ISMS-P 점검 보고서

ISMS-P 전체 101개 통제항목 중 14개를 자동 분석과 연계하고, 나머지 87개는 수동 점검 대상으로 제공합니다.

| 분석 연계 수준 | 항목 수 | 설명 |
| --- | ---: | --- |
| `FULL` | 3 | 정의된 기술적 자동 점검 범위 내 판정 |
| `PARTIAL` | 4 | 일부 기술적 근거 분석 |
| `REFERENCE_ONLY` | 7 | 관련 분석 근거 참고용 제공 |
| `NONE` | 87 | 수동 점검 |

FULL 항목은 특수 계정 및 권한 관리(2.5.5), 접근권한 검토(2.5.6), 응용프로그램 접근(2.6.3)입니다.

접근권한 검토에는 증적 부족 시 충족으로 판정하지 않는 fail-closed 원칙을 적용합니다. 사용 기록 미제공과 분석 대상 미매칭을 구분하고, 유효한 증적의 위험 여부에 따라 판정합니다.

보고서는 PDF, DOCX, XLSX, CSV, JSON 형식으로 내보낼 수 있습니다. 본 기능은 내부 점검 및 인증 준비를 지원하며, 실제 ISMS-P 인증심사를 대체하지 않습니다.

## 6. AI 보안 어시스턴트

RAG(Retrieval-Augmented Generation)를 기반으로 현재 분석 결과, 판정 근거, 제품 문서 및 관련 지식에서 질문에 필요한 정보를 검색하여 답변을 제공합니다. 근거 검증 게이트와 결정론적 대체 응답을 통해 근거 없는 주장 및 판정 결과와의 모순을 제한하도록 설계했습니다.

질문 예시:

- 현재 분석에서 가장 우선적으로 검토해야 할 위험은 무엇인가요?
- 이 권한 상승 경로가 탐지된 이유는 무엇인가요?
- 미사용 권한 중 어떤 권한을 먼저 검토해야 하나요?
- ISMS-P 접근권한 검토 항목의 판정 근거는 무엇인가요?

LLM 연동은 선택 사항이며, 핵심 위험 판정은 LLM 없이 수행할 수 있습니다.

## 7. 설치 및 실행

### 실행 환경

- Node.js 20 이상 및 npm
- Python 3.12 권장
- Git 및 GitHub 계정(실제 저장소 연동 시)

저장소를 내려받은 뒤 프로젝트 루트에서 실행합니다.

```bash
npm install --include=dev
python -m pip install -r requirements.txt
```

### 환경변수 설정

기존 `apps/api/.env`가 없는 경우에만 예제 파일을 복사합니다.

macOS / Linux:

```bash
cp apps/api/.env.example apps/api/.env
```

Windows PowerShell:

```powershell
Copy-Item apps/api/.env.example apps/api/.env
```

| 환경변수 | 설명 |
| --- | --- |
| `NODE_ENV` | 로컬 개발 시 `development` |
| `DEV_BYPASS_AUTH` | 로컬 개발용 로그인 우회. 외부 배포 시 비활성화 |
| `SESSION_SECRET` | 새로 생성한 안전한 임의 문자열 |
| `PYTHON_BIN` | 의존성이 설치된 Python 실행 파일 경로(필요 시 지정) |
| `ANALYZER_ROOT` | 프로젝트 절대 경로(필요 시 지정) |
| `GITHUB_OAUTH_*`, `GITHUB_APP_*` | 실제 GitHub 로그인 및 저장소 접근 시 설정 |
| `LLM_MODEL`, `GEMINI_API_KEY` | 선택적 LLM 연동 설정 |

실제 비밀키 및 `.env`는 저장소에 커밋하지 않습니다. 자세한 설정은 [환경변수 예제](apps/api/.env.example)와 [실행 안내](팀원_실행안내.md)를 참고합니다.

### 웹 서비스 실행

각각 별도의 터미널에서 실행합니다.

```bash
# Terminal 1: API
npm run dev:api
```

```bash
# Terminal 2: Web
npm run dev:web
```

- Web: Vite가 출력한 주소(기본 `http://127.0.0.1:5173`)
- API: `http://localhost:8080`

### 분석 엔진 단독 실행

```bash
python -m analyzer test-repos/repo1-mixed --name repo1 -o reports/repo1.json
```

## 8. 시연 및 활용 흐름

1. GitHub 저장소와 브랜치, Terraform 루트를 선택합니다.
2. STATIC 또는 사용 기록을 포함하는 RUNTIME_ENHANCED 모드로 분석합니다.
3. 탐지된 위험의 심각도, 판정 티어 및 근거를 확인합니다.
4. 권한 그래프에서 상승 경로와 차단 지점을 검토합니다.
5. 사용 기록이 제공된 경우 미사용 권한과 조치 우선순위를 확인합니다.
6. ISMS-P 보고서를 확인하고 필요한 형식으로 내보냅니다.
7. AI 보안 어시스턴트를 통해 분석 결과와 조치 방안을 질의합니다.

시연에는 가상의 협업 SaaS 환경인 Flowdesk를 활용했습니다. 탐지 건수 및 경로 수는 입력 데이터, 커밋 및 분석 엔진 버전에 따라 달라질 수 있으므로 현재 분석 결과를 기준으로 확인합니다.

## 9. 테스트 및 검증

```bash
python -m pytest -q
npm run test
npm run type-check
npm run build
```

개발 과정에서는 결정론적 재현성, 위험 판정, 그래프 연결 및 집계 정합성, 증적 처리, API와 웹 화면 연동을 검증하고 회귀 테스트를 보완했습니다.

| 검증 기록 | 결과 |
| --- | --- |
| 2026-11-26 경로 집계 개선 | API 테스트 114개, 웹 테스트 43개 통과 및 타입 검사·빌드 통과 |
| ISMS-P usage 증적 개선 | 신규 Python 회귀 테스트 16개, Jest 형식 테스트 14개 통과(별도 러너 사용, 수정 기록 기준) |

위 결과는 각 수정 시점의 검증 기록이며 최종 통합본 전체를 동일 환경에서 재실행한 결과는 아닙니다. 테스트 통과 건수는 실제 모든 AWS 환경에 대한 탐지 정확도를 의미하지 않습니다.

## 10. 분석 범위 및 한계

- Terraform 코드에 정의된 정보와 지원하는 탐지 규칙을 분석 대상으로 합니다. 실제 배포 상태와 코드 사이에 차이가 존재할 수 있습니다.
- 복잡한 조건부 정책, 교차 계정 권한 및 AWS의 모든 실효 권한 평가 조건을 완전히 모델링하지는 않습니다.
- 지원되는 기법 및 역할 위임 경로를 분석하며, 모든 가능한 AWS 공격 체인의 탐색 또는 공격 성공 증명을 보장하지 않습니다.
- 사용도 분석은 제공된 로그와 매칭된 주체에 한정됩니다. 일부 주체의 증적이 누락된 경우 추가 확인이 필요합니다.
- ISMS-P 자동 분석은 기술적 점검 범위에 한정되며 관리적·물리적 통제 및 운영 증적은 별도 확인이 필요합니다.
- AI 답변의 근거 검증을 지원하지만 생성형 AI의 오류 가능성을 완전히 제거하지는 않습니다.

향후 실효 권한 평가 및 교차 계정 분석 고도화, 다양한 실제 환경에서의 검증 확대, CI/CD 연계 등을 통해 분석 범위와 실무 활용성을 개선할 수 있습니다.

## 11. 프로젝트 구조

```text
Permetric/
├── analyzer/               # Python 분석 엔진
│   ├── core/               # Terraform 수집, SPG, 정책 시뮬레이션, 탐지
│   ├── evidence/           # 근거 부착 및 사용도 분석
│   ├── ismsp/              # ISMS-P 매퍼 및 RAG 질의응답
│   └── tests/              # 분석 엔진 및 회귀 테스트
├── apps/
│   ├── api/                # NestJS API 서버
│   └── web/                # React 웹 클라이언트
├── packages/contracts/     # OpenAPI 및 공유 계약
├── dashboard/              # 엔진 결과의 정적 HTML 시각화 도구
├── test-repos/             # Terraform 테스트 입력
├── test-cloudtrail/        # 권한 사용도 분석용 샘플
├── docs/                   # 기술 문서 및 설계 결정 기록
├── deploy/                 # 배포 관련 구성 및 스크립트
├── reports/                # 개발 과정의 분석 결과 예시
├── requirements.txt
├── package.json
└── README.md
```

## 12. 기술 문서 및 참고자료

- [권한 상승 경로 집계 수정 내역(2026-11-26)](Permetric_수정내역_2026-11-26.md)
- [ISMS-P usage 증적 처리 최종 변경 내역](docs/ISMS-P_usage증적_최종수정내역.md)
- [다중 소스 사용도 분석 설계](docs/ADR_D27_usage-evidence-v2.md)
- [RAG 구현 기록](docs/CHAT_V5_IMPLEMENTATION.md)
- [RAG API 연동 문서](docs/CHAT_API_INTEGRATION.md)
- [AWS IAM 정책 평가 로직](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Terraform 문서](https://developer.hashicorp.com/terraform/docs)
- [KISA ISMS-P 인증제도](https://isms.kisa.or.kr/)
- [Prowler](https://github.com/prowler-cloud/prowler) — ISMS-P 매핑 참고 자료

설계 및 수정 기록은 작성 당시의 개발 이력을 포함하므로 최신 실행 결과와 구분하여 참고합니다.

---

**Permetric · 종단형 PBL · A-I-AM**
