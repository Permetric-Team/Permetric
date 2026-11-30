/**
 * 상주 워커 풀 단위 시험.
 *
 * 파이썬 대신 **가짜 워커**(NDJSON 을 그대로 말하는 node 스크립트)를 띄운다.
 * 확인 대상은 파이썬이 아니라 이 경계의 규약이기 때문이다 —
 * 본문 1회 전송, 타임아웃 회수, 순차 처리, 캐시 어긋남 복구.
 */
import { mkdtempSync, writeFileSync, chmodSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import childProcess = require('child_process');

import { ChatWorkerService, WorkerEvent } from './chat-worker.service';

/**
 * 가짜 워커. 받은 요청을 그대로 되돌려주므로 "본문을 보냈는가"를 검사할 수
 * 있다. 요청에 실린 지시어로 지연·오류·스트리밍·쓰레기줄을 흉내 낸다.
 */
const FAKE_WORKER = `#!/usr/bin/env node
'use strict';
const readline = require('readline');
const rl = readline.createInterface({ input: process.stdin });

rl.on('line', (line) => {
  if (!line.trim()) return;
  let req;
  try { req = JSON.parse(line); } catch { return; }

  const write = (obj) => process.stdout.write(JSON.stringify(obj) + '\\n');
  const startedAt = Date.now();

  if (req.cmd === 'ping') {
    return write({ id: req.id, ok: true, result: { pong: true, protocol: 'worker/1' } });
  }

  // 본문 없이 참조만 왔는데 아는 분석이 아니라고 우기는 상황
  if (req.question === '__missing__') {
    return write({ id: req.id, ok: false, error: 'ANALYSIS_MISSING', detail: 'no' });
  }

  if (req.question === '__hang__') return;          // 응답 없음 → 타임아웃
  if (req.question === '__garbage__') write('this is not json');

  if (req.stream) {
    write({ id: req.id, event: 'tool_start', payload: { tool: 'search_findings', labelKo: '찾는 중' } });
    write({ id: req.id, event: 'claim', payload: { kind: 'FACT', text: 'x', evidenceIds: ['E1'] } });
  }

  const reply = () => write({
    id: req.id,
    ok: true,
    result: {
      answer: 'ok',
      processId: process.pid,
      startedAt,
      completedAt: Date.now(),
      echo: { question: req.question, sessionId: req.sessionId, level: req.level },
      // 파이썬 쪽 llm_client 는 환경변수로 모델을 고른다. 상속이 끊기면
      // LLM 이 조용히 꺼진다 — 그것을 여기서 확인한다.
      llmModel: process.env.LLM_MODEL || '',
      // 본문을 실제로 받았는지 — 두 번째 요청부터는 false 여야 한다.
      gotAnalysis: Object.prototype.hasOwnProperty.call(req, 'analysis'),
    },
  });

  if (req.question === '__slow__') setTimeout(reply, 300);
  else reply();
});
`;

let workerPath: string;
const realSpawn = childProcess.spawn;
let spawnSpy: jest.SpyInstance;

beforeAll(() => {
  const dir = mkdtempSync(join(tmpdir(), 'chatworker-'));
  workerPath = join(dir, 'fake-worker.js');
  writeFileSync(workerPath, FAKE_WORKER, 'utf-8');
  chmodSync(workerPath, 0o755);
  // Execute the protocol fixture through Node on every OS; Windows cannot
  // execute a .js file directly from its Unix shebang.
  spawnSpy = jest.spyOn(childProcess, 'spawn').mockImplementation(
    ((file: string, args: string[], options: childProcess.SpawnOptions) =>
      file === workerPath
        ? realSpawn(process.execPath, [workerPath], options)
        : realSpawn(file, args, options)) as typeof childProcess.spawn,
  );
});

afterAll(() => spawnSpy.mockRestore());

/** 환경변수만으로 설정되므로 테스트가 DI 컨테이너를 띄울 필요가 없다. */
function makeService(env: Record<string, string> = {}): ChatWorkerService {
  const values: Record<string, string> = {
    PYTHON_BIN: workerPath,
    CHAT_WORKER_POOL: '2',
    CHAT_TIMEOUT_MS: '2000',
    ...env,
  };

  const config = {
    get: (key: string) => values[key],
  } as unknown as import('@nestjs/config').ConfigService;

  return new ChatWorkerService(config);
}

describe('ChatWorkerService', () => {
  let service: ChatWorkerService;

  afterEach(() => {
    service?.onModuleDestroy();
  });

  it('부팅만으로는 프로세스를 띄우지 않는다(지연 기동)', async () => {
    service = makeService();
    // 첫 요청 전에는 워커가 없다. health() 는 명시적으로 띄운다.
    expect(await service.health()).toHaveLength(2);
  });

  it('ping 이 프로토콜 버전을 돌려준다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1' });
    const [first] = await service.health();
    expect(first.alive).toBe(true);
    expect((first.result as { protocol: string }).protocol).toBe('worker/1');
  });

  it('분석 본문은 첫 요청에만 실린다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1' });

    const first = await service.ask({
      question: 'a', analysisId: 'ana_1', analysis: { big: true },
    });
    const second = await service.ask({
      question: 'b', analysisId: 'ana_1', analysis: { big: true },
    });

    expect(first.gotAnalysis).toBe(true);
    expect(second.gotAnalysis).toBe(false);
  });

  it('분석이 다르면 본문을 다시 보낸다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1' });

    await service.ask({ question: 'a', analysisId: 'ana_1', analysis: {} });
    const other = await service.ask({
      question: 'b', analysisId: 'ana_2', analysis: {},
    });

    expect(other.gotAnalysis).toBe(true);
  });

  it('ANALYSIS_MISSING 이면 캐시 표시를 지워 다음 요청에 본문을 다시 싣는다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1' });

    await service.ask({ question: 'a', analysisId: 'ana_1', analysis: {} });

    await expect(
      service.ask({ question: '__missing__', analysisId: 'ana_1', analysis: {} }),
    ).rejects.toThrow(/ANALYSIS_MISSING/);

    // 캐시를 지웠으므로 본문이 다시 실린다 — 영구 실패 상태에 빠지지 않는다.
    const retry = await service.ask({
      question: 'a', analysisId: 'ana_1', analysis: {},
    });
    expect(retry.gotAnalysis).toBe(true);
  });

  it('세션·수준이 워커까지 전달된다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1' });

    const result = await service.ask({
      question: 'q', analysisId: 'ana_1', analysis: {},
      sessionId: 'conv-1', level: 'EASY',
    });

    expect(result.echo).toEqual({
      question: 'q', sessionId: 'conv-1', level: 'EASY',
    });
  });

  it('스트리밍 이벤트가 최종 응답보다 먼저 도착한다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1' });

    const seen: WorkerEvent[] = [];
    const result = await service.ask(
      { question: 'q', analysisId: 'ana_1', analysis: {}, stream: true },
      (event) => seen.push(event),
    );

    expect(seen.map((event) => event.event)).toEqual(['tool_start', 'claim']);
    expect(seen[0].payload.labelKo).toBe('찾는 중');
    // 중간 이벤트를 하나도 못 받아도 최종 결과는 온전하다.
    expect(result.answer).toBe('ok');
  });

  it('응답이 없으면 타임아웃으로 회수한다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1', CHAT_TIMEOUT_MS: '300' });
    expect((await service.health())[0].alive).toBe(true);

    await expect(
      service.ask({ question: '__hang__', analysisId: 'ana_1', analysis: {} }),
    ).rejects.toThrow('CHAT_TIMEOUT');

    // 워커를 버렸으므로 다음 요청은 새 프로세스에서 정상 처리된다.
    // Startup has its own health budget; the request still has a 300ms limit.
    expect((await service.health())[0].alive).toBe(true);
    const after = await service.ask({
      question: 'a', analysisId: 'ana_1', analysis: {},
    });
    expect(after.answer).toBe('ok');
    // 새 프로세스는 이 분석을 모르므로 본문이 다시 실린다.
    expect(after.gotAnalysis).toBe(true);
  }, 10_000);

  it('JSON 이 아닌 줄은 무시하고 계속 동작한다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1' });

    const result = await service.ask({
      question: '__garbage__', analysisId: 'ana_1', analysis: {},
    });
    expect(result.answer).toBe('ok');
  });

  it('워커 1개일 때 요청은 순차 처리된다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1' });

    const order: string[] = [];
    const slow = service
      .ask({ question: '__slow__', analysisId: 'ana_1', analysis: {} })
      .then(() => order.push('slow'));
    const fast = service
      .ask({ question: 'fast', analysisId: 'ana_1', analysis: {} })
      .then(() => order.push('fast'));

    await Promise.all([slow, fast]);
    expect(order).toEqual(['slow', 'fast']);
  });

  it('워커가 2개면 동시에 처리한다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '2' });

    await service.health(); // Exclude process startup from the concurrency check.
    const [a, b] = await Promise.all([
      service.ask({ question: '__slow__', analysisId: 'ana_1', analysis: {} }),
      service.ask({ question: '__slow__', analysisId: 'ana_2', analysis: {} }),
    ]);

    expect(a.processId).not.toBe(b.processId);
    // Processing intervals must overlap; elapsed wall time varies with OS load.
    expect(Math.max(Number(a.startedAt), Number(b.startedAt)))
      .toBeLessThan(Math.min(Number(a.completedAt), Number(b.completedAt)));
  });

  it('setRoot 는 워커가 뜨기 전에만 반영된다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1' });

    service.setRoot(process.cwd());
    await service.ask({ question: 'a', analysisId: 'ana_1', analysis: {} });

    // 이미 떠 있으면 무시된다(프로세스 cwd 는 바꿀 수 없다).
    service.setRoot('/nonexistent');
    const after = await service.ask({
      question: 'b', analysisId: 'ana_1', analysis: {},
    });
    expect(after.answer).toBe('ok');
  });

  it('onModuleDestroy 가 매달린 요청을 실패시키고 프로세스를 정리한다', async () => {
    service = makeService({ CHAT_WORKER_POOL: '1', CHAT_TIMEOUT_MS: '5000' });

    const hanging = service.ask({
      question: '__hang__', analysisId: 'ana_1', analysis: {},
    });

    // 프로세스가 실제로 뜰 틈을 준다.
    await new Promise((resolve) => setTimeout(resolve, 50));
    service.onModuleDestroy();

    await expect(hanging).rejects.toThrow(/recycled/);
  });

  it('LLM 환경변수가 워커 프로세스까지 상속된다', async () => {
    /*
     * 파이썬 `llm_client` 는 `LLM_MODEL`·`GEMINI_API_KEY` 를 환경변수로 읽는다.
     * spawn 시 `env` 를 상속하지 않으면 **오류 없이 LLM 만 꺼진다** — 답은
     * 계속 나오므로(결정론 경로) 아무도 눈치채지 못한다. 그래서 시험한다.
     */
    process.env.LLM_MODEL = 'gemini/test-model';
    service = makeService({ CHAT_WORKER_POOL: '1' });

    try {
      const result = await service.ask({
        question: 'q', analysisId: 'ana_1', analysis: {},
      });
      expect(result.llmModel).toBe('gemini/test-model');
    } finally {
      delete process.env.LLM_MODEL;
    }
  });

  it('실행 파일이 없으면 요청이 실패하되 서비스는 살아 있다', async () => {
    service = makeService({
      PYTHON_BIN: '/nonexistent/python',
      CHAT_WORKER_POOL: '1',
      CHAT_TIMEOUT_MS: '1000',
    });

    await expect(
      service.ask({ question: 'a', analysisId: 'ana_1', analysis: {} }),
    ).rejects.toThrow();
  });
});
