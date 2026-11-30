# 대화형 RAG v5 — NestJS 연동

> 설계: `docs/ADR_D28_chat-rag-v5.md` §12(계약) · §13(상주 워커)
> 구현 현황: `docs/CHAT_V5_IMPLEMENTATION.md`

이 문서는 **파이썬 쪽이 아니라 API 쪽에서 무엇이 왜 바뀌었는지** 를 다룬다.
v1 에서 사용자가 겪은 증상 중 상당수는 파이썬 검색기가 아니라 이 경계에서
생겼기 때문이다.

---

## 1. v1 이 실패한 지점 세 곳

### 1.1 DTO 가 대화 이력을 삼켰다 — 가장 조용한 실패

`main.ts` 는 이렇게 되어 있다.

```ts
app.useGlobalPipes(
  new ValidationPipe({ whitelist: true, transform: true }),
);
```

`whitelist: true` 는 **DTO 에 선언되지 않은 필드를 예외 없이 제거한다.**
그리고 v1 의 DTO 는 이랬다.

```ts
export class ChatRequestDto {
  @IsString() @MinLength(1) @MaxLength(1000)
  question!: string;
}
```

즉 프런트가 `conversationId` 를 보내도, `viewContext` 를 보내도, 서버 코드에
도달하기 전에 사라졌다. **오류도 경고도 없이** 사라진다. "후속 질문이 맥락을
못 잡는다"는 증상의 원인이 검색 품질이 아니라 여기였다.

두 번째 관문도 있었다. 컨트롤러가 필드를 손으로 골라 넘겼다.

```ts
return this.svc.getChatResponse(id, body.question);   // ← body 의 나머지는 버려짐
```

DTO 에 필드를 추가해도 이 줄을 고치지 않으면 여전히 도달하지 못한다.
그래서 v5 는 **body 를 통째로** 넘긴다.

### 1.2 타임아웃이 없었다

```ts
proc.on('error', reject);
proc.on('close', (code) => { ... });     // ← 이 둘만 청취
```

프로세스가 살아 있는 채로 아무것도 쓰지 않으면 `close` 는 오지 않는다.
LLM 호출이 매달리면 **요청도 프로세스도 영원히 매달린다.** 사용자에게는
"응답 없음"으로, 서버에는 좀비 프로세스로 나타난다.

### 1.3 요청마다 프로세스를 새로 띄웠다

v5 는 첫 요청에서 E1 코퍼스와 E2 소스 색인(475 청크 / 55 파일)을 만든다.
실측(`python -m analyzer.ismsp.bench_worker`, 2코어):

```
콜드 스타트   첫 요청 788ms   (그중 E2 색인 구축 740ms)
웜 지연       p50 11.4ms · p95 12.2ms
```

**65배 차이다.** 요청마다 프로세스를 띄우면 사용자는 매 메시지마다 788ms 를
문다. 게다가 동시 접속자 10명이면 파이썬 10개가 각자 분석 전체와 색인을
메모리에 들고 있다(워커당 64.7MB).

---

## 2. 바뀐 파일

| 파일 | 변경 |
|---|---|
| `apps/api/src/analyses/chat.dto.ts` | **신규** — v5 요청/응답 계약 |
| `apps/api/src/analyses/chat-worker.service.ts` | **신규** — 상주 워커 풀 |
| `apps/api/src/analyses/analysis.dto.ts` | `ChatRequestDto` 를 `chat.dto` 에서 재수출 |
| `apps/api/src/analyses/analyses.controller.ts` | body 통째로 전달 · `/chat/stream` 추가 |
| `apps/api/src/analyses/analyses.service.ts` | `runChatRag` 제거 → 워커 풀 · 분석 본문 캐시 |
| `apps/api/src/analyses/analyses.module.ts` | `ChatWorkerService` 등록 |
| `apps/api/src/analyses/chat-worker.service.spec.ts` | **신규** — 워커 풀 단위 시험 14건 |
| `apps/api/tsconfig.json` · `tsconfig.spec.json` · `package.json` | 시험 배선(`@types/jest`·jest 설정) |
| `packages/contracts/openapi.yaml` | `ChatRequest`/`ChatResponse` 스키마 · `/chat/stream` |
| `apps/web/src/features/chat/chat-store.ts` | `conversationId` · `level` |
| `apps/web/src/features/chat/chat-panel.tsx` | 새 필드 전송 · SSE 수신 · 해소 결과 표시 |

---

## 3. 상주 워커 프로토콜

`ChatWorkerService` ↔ `analyzer.ismsp.chat_worker` 는 **NDJSON** 으로 말한다.
요청 한 줄, 응답 한 줄.

```
→ {"id":"0-1","question":"S3 문제 있어?","analysisId":"ana_01","analysis":{...},"sessionId":"c-uuid"}
← {"id":"0-1","ok":true,"result":{ ...ChatResponse... }}
```

`stream: true` 이면 최종 응답 앞에 진행 이벤트가 여러 줄 온다.

```
← {"id":"0-1","event":"resolved","payload":{"rewritten":"...","isFollowUp":true}}
← {"id":"0-1","event":"tool_start","payload":{"tool":"search_findings","labelKo":"위반 항목 찾는 중"}}
← {"id":"0-1","event":"claim","payload":{"kind":"FACT","text":"...","evidenceIds":["E1"]}}
← {"id":"0-1","ok":true,"result":{...}}
```

제어 명령: `{"cmd":"ping"}` · `stats` · `reset` · `shutdown`.

### 3.1 설계상의 선택 세 가지

**워커 1개는 요청을 순차 처리한다.** NDJSON 은 순차 프로토콜이고, 파이썬
쪽에서 스레드를 쓰면 GIL 과 코퍼스 공유 상태가 얽힌다. 병렬성은 프로세스
경계로 밀어냈다 — 풀 크기(`CHAT_WORKER_POOL`, 기본 2)가 곧 동시 처리 수다.

**타임아웃이 걸리면 워커를 죽인다.** 재사용하지 않는다. 순차 프로토콜에서
매달린 요청 하나는 그 뒤 모든 요청의 응답을 밀어버린다. 캐시를 잃더라도
프로세스를 버리는 편이 싸다.

**분석 본문은 처음 한 번만 보낸다.** 이후에는 `analysisId` 만 보낸다.
`WorkerProcess.known` 이 어느 분석을 이미 보냈는지 기억하고, 스케줄러는
그 분석을 아는 워커를 우선 배정한다(warm 우선). 워커가 죽으면 `known` 도
비워지고, 워커가 `ANALYSIS_MISSING` 을 돌려주면 캐시 표시를 지운다 —
**본문 없이 참조만 보내다 영구히 실패하는 상태가 생기지 않는다.**

### 3.2 환경 변수

| 변수 | 기본 | 의미 |
|---|---|---|
| `PYTHON_BIN` | `python` | 파이썬 실행 파일 |
| `ANALYZER_ROOT` | 자동 탐색 | `analyzer` 패키지가 보이는 디렉터리 |
| `CHAT_WORKER_POOL` | `2` | 상주 워커 수 (근거는 아래 3.3) |
| `CHAT_TIMEOUT_MS` | `30000` | 요청당 하드 타임아웃 |
| `CHAT_AUDIT_PATH` | 없음 | 감사 로그 JSONL 경로 |

LLM 설정(`LLM_MODEL`·`GEMINI_API_KEY`·`LLM_TEMPERATURE`)은 별도로 전달하지
않는다. spawn 시 `process.env` 를 그대로 상속하므로 NestJS 가 `.env` 에서
읽은 값이 파이썬 워커까지 간다. **이 상속이 끊기면 오류 없이 LLM 만 꺼진다** —
답변은 결정론 경로로 계속 나오므로 아무도 눈치채지 못한다. 그래서 시험으로
못 박아 두었다(`chat-worker.service.spec.ts`).

프로세스는 **첫 채팅 요청에서** 뜬다(지연 기동). 채팅을 쓰지 않는 배포·테스트
환경은 파이썬이 없어도 부팅에 영향받지 않는다.

### 3.3 풀 크기 기본값이 2 인 이유

측정값(2코어, LLM 끔, 동시 요청 12건):

| 풀 크기 | 처리량 | 요청당 |
|---|---|---|
| 1 | 84.7 req/s | 11.8ms |
| 2 | 155.7 req/s | 6.4ms |
| 4 | 162.5 req/s | 6.2ms |

1 → 2 는 1.84배가 되지만 2 → 4 는 4% 늘고 메모리만 2배가 된다. 워커는 요청을
순차 처리하므로 동시 처리 수가 결국 코어 수를 넘지 못하기 때문이다.
**기본값은 코어 수에 맞춘다.** 코어가 많은 장비라면 `CHAT_WORKER_POOL` 을
올리는 것이 맞다.

LLM 을 켜면 이 표는 의미가 달라진다. 지연을 모델 응답시간이 지배하므로
조절 손잡이는 풀 크기가 아니라 `CHAT_TIMEOUT_MS` 다.

---

## 4. 서비스 계층

### 4.1 분석 본문은 분석당 한 번만 조립한다

`buildChatAnalysis()` 는 findings·graph·unused·ISMS-P 보고서·증적 카드를
모은다. ISMS-P 보고서는 매퍼를 다시 도는 비용이 있고, 대화는 한 분석에 대해
수십 턴 이어진다. 완료된 분석 레코드는 불변이므로(판정 결과는 수정되지 않는다)
**캐시가 낡을 수 없다.** 삽입 순서 LRU 로 최대 8건을 유지한다.

### 4.2 오류 매핑

| 상황 | 응답 |
|---|---|
| 분석 미완료 | `409 ANALYSIS_NOT_COMPLETED` |
| 워커 타임아웃 | `504 CHAT_TIMEOUT` |
| 그 외 워커 실패 | `502 CHAT_FAILED` |

차단(자격증명·인젝션·공격 절차·명백한 무관)은 **오류가 아니다.** `200` 으로
`status: "BLOCKED"` 와 함께 `blocked.alternativeKo`(대안 제안)를 돌려준다.
거절로 대화가 끝나지 않게 하기 위해서다.

---

## 5. SSE

`@Sse()` 는 GET 전용이라 질문 본문을 실을 수 없다. 그래서 `POST
/v1/analyses/:id/chat/stream` 에서 `text/event-stream` 을 직접 쓴다.
프런트도 `EventSource` 대신 `fetch` + `ReadableStream` 으로 읽는다.

```
event: tool_start
data: {"tool":"search_findings","labelKo":"위반 항목 찾는 중"}

event: done
data: { ...ChatResponse... }
```

**`done` 하나로 응답이 완결된다.** 중간 이벤트를 전부 놓쳐도 답변은 온전하다 —
진행 이벤트는 표시용이며 계약의 일부가 아니다. 프런트는 스트림 연결에
실패하면 조용히 일반 `POST /chat` 으로 되돌린다.

프록시가 SSE 를 버퍼링하면 스트리밍이 무의미해지므로
`X-Accel-Buffering: no` 를 붙인다.

---

## 6. 프런트

`conversationId` 는 `chat-store` 에 있고 패널을 닫았다 열어도 유지된다 —
사용자는 그것을 같은 대화로 인식하기 때문이다. "새 대화" 버튼이 새 UUID 를
발급해 맥락을 끊는다. 서버 DTO 가 `@IsUUID()` 를 요구하므로 `crypto.randomUUID`
가 없는 환경(비보안 컨텍스트)을 위한 폴백을 둔다.

**해소 결과를 화면에 보여준다.** "그거 → T-001" 처럼. 잘못 읽었을 때 사용자가
즉시 알아채고 고칠 수 있어야 하기 때문이다. 조용히 틀리는 것이 최악이다.

읽기 수준(`level`) 토글은 **표시 문장만** 바꾼다. 검증은 `canonicalText` 로
하므로(G-8) 쉬운 말로 바꿔도 판정 사실은 바뀌지 않는다.

---

## 7. 연동 점검 순서

```bash
# 1) 워커 단독 — 파이썬 경로와 모듈 임포트 확인
echo '{"cmd":"ping"}' | python -X utf8 -m analyzer.ismsp.chat_worker
# → {"id":"","ok":true,"result":{"pong":true,"protocol":"worker/1"}}

# 2) 파이썬 전체 테스트
python -m pytest analyzer/tests/ -q

# 3) API 타입 검사 (시험 파일은 tsconfig.spec.json 이 맡으므로 여기서 제외된다)
npm run type-check --workspace=@iacsec/api

# 3b) 워커 풀 단위 시험 — 가짜 워커로 타임아웃·순차성·캐시를 검사한다
npm test --workspace=@iacsec/api      # → 15 passed

# 3c) 부하 측정 — 풀 크기를 바꾸기 전에 재고 바꾼다
python -m analyzer.ismsp.bench_worker --report reports/chat-bench.json

# 4) 계약 스키마 검증
python -c "import yaml;yaml.safe_load(open('packages/contracts/openapi.yaml',encoding='utf-8'))"

# 5) 엔드투엔드 — 후속 질문이 해소되는지 (이게 v1 의 핵심 버그였다)
#    같은 conversationId 로 두 번 물어본다.
curl -s -X POST localhost:8080/v1/analyses/$ID/chat \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -b cookies.txt \
  -d '{"question":"가장 위험한 위반이 뭐야?","conversationId":"'$CONV'"}' | jq .answer
curl -s -X POST localhost:8080/v1/analyses/$ID/chat \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -b cookies.txt \
  -d '{"question":"그거 어떻게 고쳐?","conversationId":"'$CONV'"}' | jq .resolution
# → resolution.isFollowUp = true, resolvedReferences 에 "그거" → 앞 턴의 대상
```

5번이 통과하지 않으면 거의 항상 원인은 둘 중 하나다.
**DTO 에 필드가 없거나, 컨트롤러가 body 를 통째로 넘기지 않았거나.**


---

## 8. 워커 풀 시험이 실제로 잡은 것

`chat-worker.service.spec.ts` 는 파이썬 대신 NDJSON 을 말하는 가짜 워커를
띄운다. 검사 대상이 파이썬이 아니라 **이 경계의 규약**이기 때문이다.
작성하자마자 결함 두 개가 나왔다.

### 8.1 죽은 프로세스가 새 프로세스의 요청을 죽였다

타임아웃으로 워커를 회수하면 `kill()` 이 프로세스를 버리고 다음 요청이
새 프로세스를 띄운다. 그런데 **옛 프로세스의 `exit` 이벤트가 그 직후에
도착**해 `failAll()` 을 부르고, 방금 시작한 무관한 요청을 실패시켰다.

정상 경로에서는 절대 재현되지 않는다. 타임아웃 직후에만 나타난다.

```ts
const own = this.proc;
own.on('exit', () => {
  if (this.proc !== own) return;   // 내 프로세스가 아니면 관여하지 않는다
  ...
});
```

### 8.2 세마포어가 실제로는 직렬화하지 않았다

`busy` 플래그를 `send()` 안에서 세웠는데, `acquire()` 와 `send()` 사이에
`await` 가 있었다. 그 틈에 두 번째 요청이 **같은 워커를 idle 로 보고**
집어갔다. 워커는 요청을 순차 처리하므로 느린 요청 뒤에 빠른 요청이 끼어들어
**응답 순서가 뒤집혔다.**

수정: `busy` 는 풀이 소유하고, `acquire()` 가 워커를 찾은 **즉시, await 하기
전에** 세운다.

두 결함 모두 타입 검사나 코드 리뷰로는 보이지 않는다. 시간이 얽힌 실패는
시간을 얽는 시험으로만 잡힌다.


---

## 9. LLM 배선

`chat_generate.build_llm()` 이 `llm_client.generate_answer`(프로젝트에서 LLM 을
호출하는 유일한 지점)를 감싸 `(provider, judge)` 를 만든다. 조건은 둘이다.

1. `LLM_MODEL` 이 설정돼 있을 것
2. `litellm` 이 임포트될 것 (`requirements.txt` 에 고정돼 있다)

어느 하나라도 아니면 `(None, None)` 이고 **그것은 오류가 아니다.** 사다리는
결정론 경로로 답을 만들며, 그 문장은 도구 반환값에서 직접 구성되므로 HR 이
구조적으로 0 이다. LLM 은 표현을 풍부하게 할 뿐 사실을 만들지 않는다.

호출이 실패하면 `make_provider` 가 `{"claims": []}` 를 돌려주고 조용히 넘어간다.
G5 심판자가 죽으면 통과 처리하되 결정론 게이트(G0~G4·G6~G8)는 그대로 작동한다.

배포 후 실제로 붙었는지는 워커에게 물어보면 된다.

```bash
echo '{"cmd":"stats","id":"s"}' | python -X utf8 -m analyzer.ismsp.chat_worker
# → {"id":"s","ok":true,"result":{..., "llm": true, ...}}
```

`llm` 이 `false` 인데 켜져 있어야 한다면 확인 순서는 이렇다.
**`.env` 에 `LLM_MODEL` 이 있는가 → NestJS 가 그 `.env` 를 읽는 cwd 에서
떴는가 → `pip install -r requirements.txt` 가 돌았는가.**
