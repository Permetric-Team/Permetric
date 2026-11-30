# 대화형 RAG v5 — 구현 현황

> 설계: `docs/ADR_D28_chat-rag-v5.md`
> 연동: `docs/CHAT_API_INTEGRATION.md`
> 상태: **S1~S7 구현 완료** (파이썬 파이프라인 · 상주 워커 · NestJS 계약 · SSE · 프런트)
> 검증: `python -m pytest analyzer/tests/ -q` → **516 passed** ·
> `npm test --workspace=@iacsec/api` → **15 passed**

---

## 1. 실행

```bash
# 검색 골든셋 (39문항)
python -m analyzer.ismsp.eval_retrieval --k 3

# 적대적 입력 (333문항 · A-1~A-13 불변식)
python -m analyzer.ismsp.eval_adversarial

# 전체 테스트
python -m pytest analyzer/tests/ -q

# 단발 호출 (브리지)
echo '{"question":"S3 문제 있어?","analysis":{...}}' | python -m analyzer.ismsp.chat_cli

# 상주 워커 (NestJS 가 쓰는 경로)
echo '{"cmd":"ping"}' | python -X utf8 -m analyzer.ismsp.chat_worker
```

---

## 2. 모듈

| 파일 | 책임 |
|---|---|
| `chat_normalize.py` | 정규화·ID 추출·문자구성 태깅 |
| `chat_bm25.py` | char-bigram BM25 + RRF |
| `chat_index.py` | E1 코퍼스(분석 결과) + 정적 KB |
| `chat_retrieve.py` | 하이브리드 검색 (BM25 + 정확 ID + 별칭) |
| `chat_aggregate.py` | 결정론 집계·조치 계획 정렬 |
| `chat_source.py` | **E2 코퍼스** — 제품 소스·문서 |
| `chat_explain.py` | 용어·화면 설명, 수정 안내 |
| `chat_tools.py` | 도구 19종 단일 진입점 |
| `chat_gate.py` | 차단 4종 (시크릿·인젝션·오남용·명백한 무관) |
| `chat_verify.py` | **검증 게이트 G0~G9** |
| `chat_agent.py` | 응답 사다리 L1~L7 · 진행 이벤트 |
| `chat_session.py` | **대화 세션** — 지시대명사 해소 |
| `chat_level.py` | 읽기 수준 3단 (`text` 만 변환, `canonicalText` 불변) |
| `chat_generate.py` | LLM 프롬프트·근거 렌더·주장 파싱·판정자 |
| `chat_audit.py` | 감사 로그 JSONL · HR 집계 |
| `chat_cli.py` | stdin/stdout 브리지 (분석별 캐시·계약 조립) |
| `chat_worker.py` | **상주 워커** — NDJSON 루프 |
| `bench_worker.py` | 부하 측정 — 풀 크기 기본값의 근거 |
| `llm_client.py` | LiteLLM 단일 호출 지점 (`build_llm()` 이 감싼다) |

**자산:** `aliases.yaml` · `source_access.yaml` · `glossary.yaml` · `views.yaml` ·
`chat_goldenset.yaml`(39) · `adversarial.yaml`(333)

**API 측:** `chat.dto.ts` · `chat-worker.service.ts` (→ `docs/CHAT_API_INTEGRATION.md`)

**제거 완료:** `chat_rag.py`(v1 검색기) · `chat_context.py` · `chat_prompt.py` ·
`chat_llm.py` 와 그 전용 시험 4개. v5 는 어느 것도 참조하지 않는다.
(`_to_delete/v1-chat-removed/` 로 옮겨 두었으니 확인 후 삭제하면 된다.)

---

## 3. 설계 원리가 코드에서 실현된 지점

### 3.1 근거 화이트리스트만 남긴다

"무엇에 답할 수 있는가"를 목록으로 정하지 않는다. 근거 원천은 넷뿐이다.

| | 구현 |
|---|---|
| E1 분석 결과 | `chat_index` · `chat_aggregate` |
| E2 제품 자기문서화 | `chat_source` (447 청크 / 53 파일) |
| E3 관측 데이터 | `get_unused_permissions` · `get_fix_guidance` |
| E4 일반 지식 | LLM provider (선택) + G8 출처 강제 |

### 3.2 `exhaustive` — "없습니다"를 검증 가능하게

```
search_findings  exhaustive=False  → 부재 근거 불가
aggregate        exhaustive=True   → 부재 근거 가능
```

`aggregate(dimension="rule")` 이 `universe` − `counts` = `notFound` 를 반환하고,
G6 이 `ABSENCE` 주장을 `exhaustive:true` 근거로만 허용한다.
**검사조차 하지 않은 것을 안전하다고 보고하는 경로가 없다.**

### 3.3 사다리 — 빈손이 구조적으로 불가능

`get_analysis_overview()` 는 빈 분석에서도 결과를 반환한다. 따라서 L6 는
실패할 수 없고, G9 가 최종 안전망으로 이를 강제한다.

### 3.4 LLM 없이 동작

`provider` 미주입 시 결정론 경로만 탄다. 이 경로의 문장은 도구 반환값에서
**직접 구성**되므로 설계상 HR = 0 이다. 폐쇄망·LLM 장애에서도 사용자는
빈손이 되지 않는다.

### 3.5 LLM 은 품질 향상이지 동작 조건이 아니다

`build_llm()` 은 `LLM_MODEL` 이 설정되고 `litellm` 이 임포트될 때만
`(provider, judge)` 를 만든다. 아니면 `(None, None)` 이고 **그것은 오류가
아니다.** 결정론 경로가 이미 답을 만들어 두었기 때문이다.

배포 후 실제로 붙었는지는 워커에게 물어보면 된다.

```
$ echo '{"cmd":"stats","id":"s"}' | python -X utf8 -m analyzer.ismsp.chat_worker
{"id":"s","ok":true,"result":{..., "llm": true, ...}}
```

### 3.6 읽기 수준은 사실을 바꾸지 않는다

`apply_level()` 은 `text` 만 바꾸고 `canonicalText` 는 건드리지 않는다.
검증은 항상 `canonicalText` 로 한다(G-8). 초등학생용으로 풀어 써도
**검증 결과가 달라질 수 없다** — 문장이 쉬워지는 것과 사실이 바뀌는 것은
다른 일이기 때문이다.

---

## 4. 측정

```
검색 골든셋      recall@1 89.7%  ·  recall@3 100%   (39문항)
적대적 입력      333문항 · A-1~A-13 전수 통과 · max HR 0.0
테스트           파이썬 516 passed · API 15 passed
E2 코퍼스        475 청크 / 55 파일 · 경계 위반 0
도구             19종
```

**부하 측정** (`python -m analyzer.ismsp.bench_worker`, 2코어, LLM 끔):

```
콜드 스타트   첫 요청 788ms   (그중 E2 색인 구축 740ms)
웜 지연       p50 11.4ms · p95 12.2ms
색인 캐시     740ms → 0.002ms
워커당 메모리  64.7MB
처리량        풀 1개 84.7 req/s · 2개 155.7 · 4개 162.5
```

읽는 법:

- **콜드 788ms 대 웜 11ms — 65배.** 이 격차가 상주 워커의 존재 이유다.
  요청마다 프로세스를 띄우면 사용자는 매 메시지마다 788ms 를 문다.
  거의 전부가 E2 색인 구축(740ms)이다.
- **풀 크기 기본값 2 의 근거.** 1 → 2 는 처리량이 1.84배가 되지만
  2 → 4 는 4% 늘고 메모리만 2배가 된다. 워커는 순차 처리이므로 동시 처리
  수는 결국 코어 수를 넘지 못한다. **코어 수에 맞추는 것이 기본값**이며,
  코어가 많은 장비에서는 `CHAT_WORKER_POOL` 을 올리면 된다.
- LLM 을 켜면 이 숫자들은 의미가 달라진다. 지연은 모델 응답시간이 지배하고,
  조절 손잡이는 풀 크기가 아니라 `CHAT_TIMEOUT_MS` 가 된다.

**v1 대비** (동일 코퍼스를 v1 에도 제공한 조건):

```
결과를 1건이라도 낸 질의   v1: 15/32 (47%)  →  v5: 32/32 (100%)
```

---

## 5. 구현하며 발견해 고친 결함

| # | 결함 | 영향 |
|---|---|---|
| 1 | `\b` 가 한글 앞에서 성립하지 않아 `"2.10.2는?"` → `2.10` 으로 절단 | 통제 ID 조회 실패 |
| 2 | 같은 이유로 `"7건"`·`"72점"` 미탐지 | **G3·G4 우회** |
| 3 | `resource_name` 엔티티 패턴 누락 | 지어낸 버킷 이름이 G2 통과 |
| 4 | `views.yaml` 의 따옴표 없는 `#db2777` 이 YAML 주석으로 잘림 | 색상 설명 소실 |
| 5 | 챗 모듈 자신의 docstring 이 E2 검색을 오염 | 제품 질문에 배관 코드가 1위 |
| 6 | `ismsp-kb` 통제마다 framework ID 등록 | 정의형 질문이 14개로 분산 |
| 7 | 조사가 붙으면 정확 ID 일치 실패 (`ismsp가` ≠ `ismsp`) | 정의형 질문 오답 |
| 8 | `.git` 부재 시 커밋 핀 불가 | `sha1:<8>` 폴백 추가 |
| 9 | 모든 주장이 탈락해도 blocks 가 남아 G9 미발동 | **말 없는 응답** |
| 10 | 게이트 검사가 세션 해소 **뒤**에 실행 | 차단된 원문이 `resolution` 으로 유출 |
| 11 | 오남용 패턴이 명사형만 매칭 (`"어떻게 침투해?"` 통과) | 동사형 추가 |
| 12 | `ChatRequestDto` 에 `conversationId` 미선언 | **대화 이력이 서버에 도달조차 못 함** |
| 13 | 컨트롤러가 `body.question` 만 전달 | DTO 를 고쳐도 여전히 도달 못 함 |
| 14 | `runChatRag` 가 `close`/`error` 만 청취 | **타임아웃 없음 — 영구 매달림** |
| 15 | 워커가 `Turn` 을 그대로 반환 (answer·status·sources 없음) | **프런트가 빈 답변을 렌더** |
| 16 | 회수된 워커의 `exit` 이 새 프로세스의 요청을 실패시킴 | 타임아웃 직후 무관한 요청 실패 |
| 17 | `busy` 를 `send()` 안에서 세워 세마포어가 직렬화하지 못함 | **응답 순서 역전** |
| 18 | `top_findings` 가 잘린 목록에 `exhaustive: True` | **G6 우회 — 안 본 항목을 안전하다고 보고** |
| 19 | 순위 질문("가장 위험한 게 뭐야?")이 낱말 매칭으로 KB 통제를 답함 | 질문에 답하지 못함 |
| 20 | 같은 통제를 두 도구가 각각 소개해 문장 중복 | 답변 품질 저하 (게이트로는 안 잡힘) |
| 21 | E2 deny 가 파일 이름 나열식이라 `eval_adversarial.py`·`bench_worker.py` 가 새어 나감 | **차단 패턴·공격 문자열이 제품 문서로 인용됨** |
| 22 | `docs/ADR_D28_chat-*.md` 만 막아 `docs/CHAT_*.md` 가 새어 나감 | 챗 자기 문서가 "코드 어떻게 수정해?" 1·2위 |
| 23 | 부하 측정이 색인을 이미 만들어 둔 상태로 재서 0ms 로 나옴 | **"상주가 불필요하다"는 정반대 결론** |

2번과 10번, 14번, 18번이 특히 중요하다.

- 2번: 한글이 `\w` 에 포함되는 성질 때문에 검증 게이트가 **조용히 뚫리고
  있었다.** 테스트가 잡았다.
- 10번: 적대적 입력 A-4 가 잡았다. 차단은 했지만 원문이 다른 필드로 새어
  나갔다 — 차단의 목적은 "거절"이 아니라 "값을 남기지 않는 것"이다.
- 14번: 코드 리뷰에서는 잘 보이지 않는 결함이다. 정상 경로에서는 항상
  `close` 가 오기 때문이다.
- 18번: 이 프로젝트가 막으려던 바로 그 거짓말이 도구 안에 있었다.
  상위 5건만 보고 "그 외에는 위반이 없습니다"를 말할 수 있는 상태였다.
  `exhaustive` 는 이제 잘림 여부(`truncated`)를 따른다.

16·17번은 타입 검사나 코드 리뷰로는 보이지 않는다. 시간이 얽힌 실패라
시간을 얽는 시험(가짜 워커 + 인위적 지연)으로만 드러났다.

21·22번은 같은 실수의 재발이다(5번과 동일한 원인). **이름을 하나씩 적는
차단 목록은 새 파일이 생길 때마다 조용히 뚫린다.** 지금은 `eval_*.py` ·
`bench_*.py` · `docs/CHAT_*.md` 처럼 패턴으로 막고, "미래에 생길 이름"까지
검사하는 시험을 두었다.

23번은 측정이 거짓말을 한 경우다. 숫자를 그대로 믿었다면 상주 워커를
없애는 쪽으로 결론이 났을 것이다. 측정 코드도 검증 대상이다.

---

## 6. 남은 작업

| 항목 | 비고 |
|---|---|
| **`scoring.yaml`** | 미도입이 기본. 점수 체계는 제품 결정 사항 |
| **`_to_delete/` 정리** | 제거한 v1 파일 8개를 확인 후 삭제 |
| **`npm install` 1회** | `@types/jest` 를 devDependencies 에 추가했다. 지금은 임시로 `node_modules` 에 넣어 두었으므로, 다음 설치가 정식으로 덮어쓴다 |
| **실제 LLM 통합 시험** | 배선과 실패 흡수는 검증했으나, 실제 모델 응답으로 도는 종단 시험은 키가 있는 환경에서 |

---

## 7. 의도적 동작 변경 (기존 계약 대비)

`analyzer/tests/test_ismsp_chat_cli.py` 를 새 계약으로 교체했다.

1. **`NO_CONTEXT` 폐지** — 사다리가 반드시 걸리므로 이 상태가 존재하지 않는다.
   대신 차단 상태 `BLOCKED` 가 생겼다.
2. **`sources` 의미 변경** — 검색된 context 항목 → **실제 호출된 도구**(근거 원장).
   각 항목에 `exhaustive` 가 붙는다.
3. **LLM 부재가 `FALLBACK` 이 아님** — 결정론 경로로 정상 동작한다.

`FALLBACK` 은 이제 입력이 잘못됐거나 검증에서 강등된 경우에만 쓰인다.

---

## 8. 보안 경계 확인

```
.env                                → PATH_DENIED
apps/api/src/auth/**                → PATH_DENIED
analyzer/ismsp/chat_*.py            → PATH_DENIED   (프롬프트·차단패턴 유출 방지)
analyzer/tests/**                   → PATH_DENIED
docs/ADR_D28_chat-*.md              → PATH_DENIED
reports/** · test-repos/**          → PATH_DENIED   (분석 대상은 E1 로만)
```

허용 경로 안의 시크릿은 반환 직전 마스킹되고, **제품 소스에 심어진 인젝션**도
탐지·무해화 후 그 사실을 사용자에게 고지한다(v5 에서 새로 식별한 공격면).
