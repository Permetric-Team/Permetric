# ISMS-P 설명 생성 모듈

## 1. 목적

본 모듈은 ISMS-P 판정 엔진이 생성한 101개 통제항목의 결과를 입력받아, 기존 판정 결과를 변경하지 않고 사용자에게 제공할 한국어 설명인 `explanationKo`를 생성한다.

이 모듈은 ISMS-P 통제항목을 새로 판정하지 않는다. 판정 엔진이 생성한 `status`, `coverageLevel`, `relatedRiskDetected`, `findings`, `judgmentReasonKo`를 읽기 전용으로 사용한다.

## 2. 처리 흐름

1. ISMS-P 보고서 101개 통제항목 입력
2. 서버에서 NONE 및 MISSING 항목 템플릿 처리
3. 나머지 자동화 대상 항목을 RAG 설명 모듈에 전달
4. finding 중복 제거 및 우선순위화
5. D-1~D-6 규칙에 따라 `explanationKo` 생성
6. 판정 모순 및 환각 검증
7. 검증 통과 항목만 반환
8. 누락 또는 실패 항목은 서버에서 FALLBACK 처리
9. 서버가 `controlId` 기준으로 원본 보고서에 병합

## 3. 파일 구성

- `rag.py`
  - D-1~D-6 설명 생성
  - 최종 `controlId`, `explanationKo` 반환

- `rag_preprocess.py`
  - finding 중복 제거
  - PRIMARY, CONFIRMED, severity 기준 우선순위화
  - 설명 생성용 finding 최대 5개 제한
  - 원본 control 불변 유지

- `rag_validator.py`
  - 빈 설명 및 길이 검증
  - status와 설명의 의미 일치 검증
  - PARTIAL·REFERENCE_ONLY 담당자 검토 문구 검증
  - findings에 없는 위험 표현 차단
  - relatedRiskDetected의 true·false·null 구분
  - 원본에 없는 법령 조항 차단

- `rag_evaluation.py`
  - 자동 검증 결과 평가표 생성
  - 사람 평가용 사실 일치성, 근거성, 완전성, 간결성,
    문체 일관성, 조치 가능성 필드 제공

- `run_rag_evaluation.py`
  - 실제 보고서 JSON 기반 설명 생성 및 평가
  - JSON·CSV 평가 결과 출력

## 4. 입력

입력은 ISMS-P 엔진이 생성한 101개 통제항목 전체 보고서다.

주요 참조 필드:

- `controlId`
- `coverageLevel`
- `status`
- `relatedRiskDetected`
- `inputAssessment`
- `autoScope`
- `findings`
- `judgmentReasonKo`
- `relatedRegulations`

## 5. 출력

RAG 모듈은 아래 두 필드만 직접 반환한다.

```json
{
  "controlId": "2.10.2",
  "explanationKo": "자동 점검 범위에서 위반 4건이 확인되어 조치가 필요합니다. 다만 자동 점검 범위 외 영역은 담당자 검토가 필요합니다."
}