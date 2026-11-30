# ISMS-P usage 증적 처리 — 최종 변경 내역

- 대상: `Permetric_수정본_2026-11-26.zip`
- **1차 수정:** usage 증적이 없거나 분석 대상과 매칭되지 않는데 ISMS-P 2.5.6이 `충족`으로 판정되던 오류 교정
- **2차 수정(이번):** 판정은 그대로 두고, **미제공(`NOT_PROVIDED`)과 미매칭(`UNMATCHED`)의 판정 사유만 구분**
- 이 문서는 1·2차를 합친 **최종 상태** 기준이다. 패치(`usage-evidence-fix.patch`)도 원본 zip 대비 1·2차 누적본이다.

---

## 1. 최종 변경 파일 (6개: 수정 3, 신규 3)

| 구분 | 파일 | 차수 | 내용 |
|---|---|---|---|
| 수정 | `apps/api/src/analyses/analyses.service.ts` | 1차+2차 | import 1줄, 주석 2줄. 매퍼 입력을 `resolveUsageEvidence(report)`로 교체(1차), 같은 결과의 `state`를 `usage_state`로 함께 전달(2차) |
| 수정 | `analyzer/ismsp/mapper.py` | 2차 | 상수 1개 추가, `usage_state` 선택 인자를 3개 함수에 전달, 누락 입력 표기 분기 1줄 |
| 수정 | `analyzer/ismsp/__main__.py` | 2차 | 브리지가 `usage_state`를 읽어 매퍼에 전달(문서 주석 포함 4줄) |
| 신규 | `apps/api/src/analyses/usage-evidence.ts` | 1차 | 증적 상태 4가지를 판별하는 순수 함수(이번에 변경 없음) |
| 신규 | `apps/api/src/analyses/usage-evidence.spec.ts` | 1차 | 위 함수의 jest 회귀 테스트 14개(이번에 변경 없음) |
| 신규 | `analyzer/tests/test_ismsp_usage_evidence.py` | 1차+2차 | 회귀 테스트 12개 → **16개**(2차에서 구분 검증 4개 추가) |

변경하지 않은 것: 엔진 판정 규칙, `unused_permissions` 계산, 매퍼의 판정 로직(`_decide_status` 등), 설명 템플릿(`explanations.py`), UI·내보내기 코드, OpenAPI 계약, 보고서 문구 템플릿.

## 2. 원인 (1차)

엔진은 usage가 없을 때와, usage가 있어도 분석 대상과 매칭되는 주체가 없을 때 둘 다 `unused_permissions = []`를 내보낸다. API는 `report.unused_permissions ?? null`로 넘겼는데 `??`는 `[]`를 걸러내지 못한다. 매퍼는 `[]`를 "usage를 분석했고 위험 0건"으로 읽어 2.5.6을 `SATISFIED`로 판정했다. 매퍼의 fail-closed 분기는 `None`일 때만 동작했다.

## 3. 수정 내용

### 3-1. 1차: 증적 상태 판별 (판정 교정)

| 조건 | 판별 상태 | 매퍼 입력 | 2.5.6 |
|---|---|---|---|
| 사용 기록 미제공 | `NOT_PROVIDED` | `null` | 증적 부족 |
| 사용 기록은 있으나 미매칭 | `UNMATCHED` | `null` | 증적 부족 |
| 유효 기록·위험 없음 | `NO_RISK` | 항목 배열 | 충족 |
| 유효 기록·미사용/과다 권한 위험 | `RISK_FOUND` | 항목 배열 | 검토 필요 |

- 매칭 기준: usage 주체명(CloudTrail/Access Advisor ARN에서 추출)과 inventory의 `roleName` 또는 주소 끝 이름이 같아야 한다(`matchConfidence: NAME`). `unused_permissions` 항목은 매칭된 주체에 대해서만 생성된다.
- HTTP 500 방지: 매퍼 입력은 항상 `null` 또는 객체 배열로 강제한다. 요약 객체·문자열 배열 등 깨진 입력은 `null`(fail-closed)로 처리한다.
- 이전 버전 저장 분석(`usage_manifest` 필드 없음)은 항목이 있으면 유효 증적으로 간주해 기존 판정을 유지한다.

### 3-2. 2차: 미제공/미매칭 사유 구분 (판정 불변)

두 상태는 매퍼 입력이 모두 `null`이라 매퍼가 구분할 수 없었다. API 헬퍼가 이미 알고 있는 `state`를 **페이로드의 `usage_state`로 함께 전달**하고, 매퍼는 `usage_state == "UNMATCHED"`이고 `usage_manifest`가 `None`일 때만 누락 입력 표기를 바꾼다.

| 구분 | `inputAssessment.missingInputs` |
|---|---|
| 미제공 (기존 그대로) | `["CloudTrail", "Access Advisor"]` |
| 미매칭 (신규) | `["분석 대상과 매칭되는 사용 기록"]` |

화면·보고서·AI 어시스턴트의 사유 문구는 모두 `missingInputs`를 그대로 쓰므로, **이 한 곳(상수 1개)만 바꿔 모든 채널이 일관되게 구분된다.**

- 판정(`status`), 위험 여부, 위험 건수, 자동 점검 범위, 다른 99개 통제는 **값이 완전히 동일**(테스트로 고정).
- `usage_state`는 선택 인자(기본값 `None`)라 기존 호출은 그대로 동작한다. 모르는 값이나 유효 증적(`usage_manifest`가 `None`이 아님)에서는 무시한다.
- 문구를 바꾸려면 `mapper.py`의 `_USAGE_UNMATCHED_INPUTS` 한 줄만 고치면 된다.

## 4. 수정 전후 결과 (실행 확인)

### 4-1. 2.5.6 판정과 사유

| 상황 | 수정 전(원본) | 1차 후 | 2차 후(최종) |
|---|---|---|---|
| 미제공 | **충족** | 증적 부족 · 누락 `CloudTrail, Access Advisor` | 동일 |
| 미매칭 | **충족** | 증적 부족 · 누락 `CloudTrail, Access Advisor` (실제로는 제공됐는데 "제공되지 않음"으로 보임) | 증적 부족 · 누락 **`분석 대상과 매칭되는 사용 기록`** |
| 유효·위험 없음 | 충족 | 충족 | 충족 |
| 유효·위험 있음(4건) | 검토 필요 | 검토 필요 | 검토 필요 |

2.11.3(참고용)은 상태가 항상 `증적 부족`이며, 입력 상태가 `AVAILABLE`→`MISSING`으로 정정되고 사유가 위와 같이 구분된다.

### 4-2. 구분된 사유가 나오는 위치 (미매칭 기준)

| 채널 | 표시 내용 | 확인 방법 |
|---|---|---|
| 판정 사유 `judgmentReasonKo` | 판정에 필요한 입력(분석 대상과 매칭되는 사용 기록)이 없어 판정 불가(fail-closed). | **실행** (브리지 CLI) |
| 설명 `explanationKo` | 판정에 필요한 입력(분석 대상과 매칭되는 사용 기록)이 제공되지 않아 자동 판정을 수행하지 못했습니다. … | **실행** (템플릿, 소스 `TEMPLATE`) |
| 화면 표(`입력 부족: …`)·서랍(`— 부족: …`)·사유·설명 | `missingInputs`·`judgmentReasonKo`·`explanationKo`를 그대로 렌더링 | **코드 검토** (UI 실행 불가) |
| JSON | `status` 불변, `inputAssessment.missingInputs`·`judgmentReasonKo` 반영 | **실행** (`buildReportJsonBlob`) |
| CSV | "누락 입력" 열 = `분석 대상과 매칭되는 사용 기록` | **실행** (`buildControlRowsCsv`) |
| XLSX | CSV와 같은 `buildControlRows` 행 사용 | **실행**(행 생성) + 코드 검토(파일 생성 미실행) |
| PDF·DOCX | "근거 요약" = `입력 부족으로 미실행 · 판정에 필요한 입력(분석 대상과 매칭되는 사용 기록)이 없어 판정 불가(fail-closed).` | **실행**(`summarizeRationale`) + 코드 검토(파일 생성 미실행) |
| AI 어시스턴트 | 색인 문서 `ismsp-result:2.5.6` 본문에 동일 사유, `get_ismsp_result` 상태는 `INSUFFICIENT_EVIDENCE` | **실행** |
| 종합 요약 집계 | 충족 3 → 2(2.5.6 제외), 미제공·미매칭 동일 | **실행** (`countByCategory`·충족 집계식) |

미제공 케이스는 기존 문구(`CloudTrail, Access Advisor`)가 모든 채널에서 그대로 유지된다.

### 4-3. 실제 샘플 파일 종단 검증 (`test-cloudtrail/`, 저장소의 실제 파서 사용)

| 케이스 | 헬퍼 상태 | 2.5.6 | 누락 입력 |
|---|---|---|---|
| usage 없음 | NOT_PROVIDED | 증적 부족 | CloudTrail, Access Advisor |
| CloudTrail + 이름 일치 | RISK_FOUND | 검토 필요 | — |
| CloudTrail + 이름 불일치 | UNMATCHED | 증적 부족 | 분석 대상과 매칭되는 사용 기록 |
| Access Advisor + 이름 불일치 | UNMATCHED | 증적 부족 | 분석 대상과 매칭되는 사용 기록 |

(inventory는 `sample-repo/iam_data_team.tf`를 수기로 구성 — `hcl2` 미설치로 엔진 전체 실행 불가)

### 4-4. 기존 분석 재조회

ISMS-P 보고서는 저장되지 않고 조회 때마다 저장된 `rec.report`로 다시 계산한다. 마이그레이션 없이 수정이 반영되며, 저장 보고서 12건에서 2.5.6 `충족`이 12건 → 0건이 되었다(**실행**). 챗 분석 캐시는 프로세스 메모리라 배포 재시작 시 비워진다(**코드 검토**).

## 5. 테스트 결과

| 구분 | 개수 | 결과 | 비고 |
|---|---|---|---|
| 신규 Python 회귀 테스트 | 16 | **통과** | 1차 12 + 2차 4(사유 구분, `usage_state` 선택성, 설명·AI 도우미, 서비스 배선) |
| 신규 jest 스타일 spec | 14 | **통과** | 헬퍼 로직(변경 없음) |
| 기존 Python 테스트(실행 가능분) | 75 | **통과** | 원본에서도 75 통과 → 회귀 없음 |
| 전체(수정 후) | 91 | **전부 통과, 실패 0** | 원본 zip에 패치를 적용한 사본에서도 동일 |

실행 방법: pytest·jest가 이 환경에 없어 `test_*` 함수와 jest의 `describe/it/expect` 부분집합을 직접 호출하는 러너로 실행했다(테스트 코드는 pytest/jest 형식 그대로).

**테스트가 실제로 결함을 잡는지(변이 검증)**
- 매퍼가 `usage_state`를 무시하도록 바꾸면 4개 실패, 서비스가 `usage_state`를 넘기지 않게 바꾸면 배선 테스트 1개 실패. 복원하면 16/16.
- (1차) 헬퍼를 수정 전 로직으로 되돌리면 jest 14개 중 13개, Python 교차 검증 2개 실패.

**실행하지 못한 항목 (정직하게 구분)**

| 항목 | 상태 |
|---|---|
| `test_ismsp_chat_*`, `test_ismsp_answer_shapes`, `test_ismsp_adversarial`, `test_engine`, `test_small_terraform_audit` 등 21개 모듈 | **미실행** — `pytest`·`hcl2` 등 미설치 의존성 필요. 변경한 함수의 호출처(`__main__.py`, `test_ismsp*.py`)는 모두 기본값과 호환됨을 코드로 확인 |
| `analyses.service.ts`의 컴파일·Nest 런타임·실제 HTTP 응답 | **코드 검토만** — 변경은 `usage_state` 1개 필드 추가. 소스 확인 테스트로 배선만 고정 |
| 화면(React) 렌더링 | **코드 검토만** — `missingInputs`·`judgmentReasonKo`·`explanationKo`를 그대로 출력함을 확인 |
| PDF·DOCX·XLSX 파일 생성 | **미실행** — 라이브러리 미설치. 표시 값의 원천 함수는 실행 확인 |
| `ruff`·`mypy`·`lint-imports`·서비스 전체 `tsc` | **미실행** — 신규·변경 줄은 폭 100 이내로 맞춤 |
| 엔진 전체 실행 | **미실행** — 기존 `reports/*.json`과 엔진 함수로 대체 |

## 6. 한계 · 참고

1. **미제공과 미매칭의 사유 문구는 구분되지만**, 자동 점검 범위 결과(`autoScope.resultKo` = "입력 부족으로 미실행")와 설명 템플릿의 "제공되지 않아"라는 표현은 공통이다. 미매칭에서는 "입력 = 매칭되는 사용 기록"이므로 의미상 틀리지 않아 건드리지 않았다.
2. 일부 주체만 매칭되면(`unmatched` 존재) 매칭된 주체는 유효 증적이 되고, 매칭되지 않은 주체는 판정에서 빠진다(수정 전과 동일).
3. 2.5.5·2.6.3은 detector 실행 후 위반이 없으면 `충족`이 되는 기존 설계 그대로다.
4. 웹의 `sample-report.json`(mock 전용)에는 문구가 하드코딩돼 있으나 실제 경로에서는 쓰이지 않아 변경하지 않았다.
5. **앞선 답변 정정(유지):** "PDF/DOCX 표에 입력 부족 사유가 나오지 않는다"는 안내는 틀렸다. 두 빌더의 "근거 요약" 열은 `judgmentReasonKo`를 포함하므로 사유가 표시된다(4-2 참고).
6. 구버전 API가 `usage_state` 없이 호출해도(또는 새 매퍼가 알 수 없는 값을 받아도) 기존 동작으로 돌아가므로 배포 순서에 의존하지 않는다.

## 7. 적용 방법

- `usage-evidence-fix.patch` — 원본 zip에 `patch -p1`로 적용(원본 zip 기준 실제 적용 후 테스트까지 확인). 1·2차 누적본
- `changed-files.zip` — 변경·추가된 6개 파일(경로 유지)
- 적용 후 권장: `pnpm --filter @iacsec/api test`, `pnpm --filter @iacsec/api type-check`, `uv run pytest analyzer/tests`, `uv run ruff check .`, `uv run mypy .`
- `verify_usage_evidence_e2e.py` — 4장 수치를 재현하는 참고용 스크립트(저장소 변경 아님). 웹 모듈을 복사해 상대 import에 `.ts` 확장자를 붙인 작업 폴더와 `web_check.mjs`가 필요하다(Node 22 이상).
