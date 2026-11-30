# ADR D-27 — 사용도 근거 오버레이 v2 (다중 소스 · 액션 단위 · 위험 융합)

상태: **제안(설계 검증 완료 · 개발 대기)**  ·  선행: D-09(CloudTrail presigned), 3.7 구현, ALGO ④(last-used 주입)

## 1. 맥락
3.7에서 CloudTrail 기반 미사용 권한을 구현했다. 이제 **Access Advisor**와
**Access Analyzer(unused access)**를 추가 입력으로 확장한다. 두 소스는 성격이 다르다.
- Access Advisor(`GetServiceLastAccessedDetails`): 서비스/액션별 `LastAuthenticated`(최근성).
  **호출 횟수 없음**. 미접근이면 필드 부재. → 신호 = 최근성.
- Access Analyzer(unused findings): 역할별 `unusedPermissionDetails{serviceNamespace, actions[], lastAccessed}`.
  **미사용인 것만** 역방향으로 나열. 호출 횟수 없음. → 신호 = 존재(미사용 여부).
- CloudTrail: 이벤트 → 액션별 호출 횟수+시각. → 신호 = 빈도.

단일 count 모델(3.7)로는 부족하다. 최고 사양으로 통합 seam을 재정의한다.

## 2. 결정 — Usage Evidence 통합 모델(seam)
모든 소스를 아래 정규화 모델로 사상하고, 하위(analyzer·엔드포인트·UI)는 이 seam만 소비한다.

```
UsageEvidence {
  asOf: iso                     # 서버 스탬프(결정론 기준시각 — 최근성 계산 입력)
  source: CLOUDTRAIL|ACCESS_ADVISOR|ACCESS_ANALYZER
  signalType: FREQUENCY|RECENCY|PRESENCE   # grade가 무엇을 의미하는지 명시
  window: { days: int|null }    # 추적 기간(소스 제공 시)
  gradeVer: "usage-grade/1"     # 임계값 버전 핀(재현성)
  principals: { <key>: {
     matchConfidence: EXACT|NAME|NONE,
     services: { <svc>: Entry },
     actions:  { <svc:action>: Entry }   # 소스가 액션 단위 제공 시
  } }
}
Entry { state: USED|UNUSED, count: int|null, lastUsed: iso|null }
```

## 3. 소스별 파서 → UsageEvidence (서버 evidence 계층, 코어 불변)
- **CloudTrail**: eventName→액션, eventSource→서비스. count+lastUsed. signalType=FREQUENCY. (3.7 대비 액션 단위로 승격, 서비스 롤업 유지)
- **Access Advisor**: ServicesLastAccessed + TrackedActionsLastAccessed. LastAuthenticated 있으면 USED(lastUsed=그 값), 부재/TotalAuthenticatedEntities=0이면 UNUSED. count=null. signalType=RECENCY.
- **Access Analyzer**: unusedPermissionDetails의 서비스/액션 = UNUSED(lastUsed=lastAccessed). 부여됐으나 미사용 목록에 없으면 USED(추정). count=null. signalType=PRESENCE.

## 4. 미사용 산출 + 등급(analyzer evidence, 소스별)
inventory(부여, 액션 단위) − usage → 항목별 등급(같은 enum, 소스별 의미):
- FREQUENCY(CloudTrail): 0=Unused / <10=Low / <100=Medium / ≥100=High
- RECENCY(Advisor): 미접근=Unused / (asOf−lastUsed) >180d=Low / 30–180d=Medium / <30d=High
- PRESENCE(Analyzer): 미사용목록⊂=Unused / 그 외=High(사용 추정)
`usageCount`는 **nullable**(Advisor/Analyzer=null). 최근성은 asOf 입력 기준 → 결정론.

## 5. 위험 × 사용 융합 (킬러 — 최소권한 최강 신호)
정적 findings(principal, actions, tier)와 미사용 항목을 (주체, 서비스/액션)으로 **조인**한다.
판정에 개입하지 않는 **읽기전용 표시 파생**이다(0/0 불변).
```
removalPriority:
  UNUSED  & CONFIRMED 위험(예: iam:CreateAccessKey=CRED-THEFT) → CRITICAL_REMOVE  # 증명된 위험인데 실사용 0 → 즉시 제거해도 무손실
  UNUSED  & 위험 없음                                          → REVIEW           # 안전한 제거 후보
  USED                                                        → KEEP
riskFinding?: {rule, tier, severity}   # 조인된 정적 근거(있으면)
```
조건: matchConfidence ≥ NAME 이어야 CRITICAL_REMOVE/REVIEW 부여(오매칭 시 판정 유보).

## 6. 프로비넌스 · 커버리지 매니페스트(투명성, D-14 정합)
```
usageManifest { source, asOf, window, signalType, gradeVer,
                matched:[key], unmatched:[key] }   # 미매칭=판정 유보(거짓 '미사용' 금지)
```

## 7. 계약(openapi) 델타
- Upload intent에 `source` enum.
- UnusedPermission: `action?`, `state`, `signalType`, `source`, `matchConfidence`, `removalPriority`, `riskFinding?` 추가 · `usageCount` nullable.
- unused-permissions 응답에 `usageManifest`.

## 8. UI
- 업로드: 소스 선택(CloudTrail/Advisor/Analyzer) + 포맷 힌트.
- 미사용 표: 주체·서비스(·액션)·상태·신호(횟수 or "N일 전 사용" or "사용")·등급·removalPriority 배지·출처 배지.
  CRITICAL_REMOVE 강조. null 횟수는 "—". 미매칭은 "판정 유보" 별도 섹션. 매니페스트 배너(출처·기간·매칭율).

## 9. 불변식 · 검증
- **0/0 소리성**: 세 소스·융합 모두 오버레이/표시 파생. CONFIRMED tier·findings는 사용도와 무관하게 결정. 사용도가 판정을 뒤집거나 소견을 숨기지 않는다.
- **결정론**: asOf 입력화(최근성)·임계값 버전 핀·조인은 결정 집합 연산. 파서는 서버(evidence).
- **완전성/정직**: 미매칭=unknown(거짓 미사용 금지). 액션 단위 없으면 서비스로 폴백. 와일드카드(*)는 액션 열거 대신 서비스 단위 유지(폭발 방지).
- **FMEA**: null→"0" 오인 렌더 금지 / 최근성≠빈도 description 명시 / Analyzer 'used'는 추정 표기 / 오매칭은 CRITICAL 금지.
- **계약 호환**: 전부 가산·optional, usageCount 확장(nullable). 기존 3.7 CloudTrail 경로 유지.

## 10. 상태
설계 다회 검증 통과. 개발 순서: 계약(§7) → 서버 파서 2종+seam 확장 → 융합/매니페스트 → UI → 통합검증.
