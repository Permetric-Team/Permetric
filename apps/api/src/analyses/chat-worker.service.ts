/**
 * 상주 워커 풀 (ADR D-28 v5 §13).
 *
 * v1 의 문제:
 *   - 채팅 메시지마다 `spawn(python)` → 코퍼스를 매번 다시 만든다.
 *     v5 는 그 위에 E2 소스 색인(수백 청크)이 얹히므로 비용이 더 커진다.
 *   - `runChatRag` 가 `close`/`error` 만 청취 → **타임아웃이 없다.**
 *     LLM 이 응답을 안 주면 요청도 프로세스도 영원히 매달린다.
 *   - 동시성 제한이 없어 사용자 10명이면 파이썬 10개가 각자 분석 전체를
 *     메모리에 들고 있다.
 *
 * 이 서비스가 하는 일:
 *   - 워커 N개를 상주시키고 NDJSON 으로 통신한다(요청 1줄 → 응답 1줄).
 *   - 워커 1개는 요청을 **순차 처리**한다. 병렬은 풀 크기로 조절한다
 *     (스레드·GIL 복잡도를 프로세스 경계로 밀어낸다).
 *   - 요청마다 타임아웃을 걸고, 초과하면 **그 워커를 죽이고 새로 띄운다.**
 *     NDJSON 은 순차 프로토콜이라 매달린 요청 하나가 워커를 오염시킨다.
 *   - 분석 본문은 처음 한 번만 보내고 이후에는 `analysisId` 로 참조한다.
 *
 * 지연 기동: 프로세스는 첫 요청에서 뜬다. 부팅만으로 파이썬을 띄우지 않으므로
 * 채팅을 안 쓰는 배포·테스트 환경이 영향을 받지 않는다.
 */
import { Injectable, Logger, OnModuleDestroy, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { ChildProcessWithoutNullStreams, spawn } from 'child_process';
import { createInterface, Interface } from 'readline';

export interface WorkerRequest {
  question: string;
  analysisId: string;
  /** 제어 명령(ping·stats·reset·shutdown). 있으면 질의 경로를 타지 않는다. */
  cmd?: string;
  analysis?: unknown;
  sessionId?: string;
  userId?: string;
  level?: string;
  shape?: string;
  stream?: boolean;
  timeoutS?: number;
}

export interface WorkerEvent {
  event: string;
  payload: Record<string, unknown>;
}

export interface WorkerOptions {
  poolSize?: number;
  timeoutMs?: number;
  pythonBin?: string;
  cwd?: string;
  auditPath?: string;
}

interface Pending {
  resolve: (value: Record<string, unknown>) => void;
  reject: (reason: Error) => void;
  timer: NodeJS.Timeout;
  onEvent?: (event: WorkerEvent) => void;
}

const DEFAULT_POOL = 2;
const DEFAULT_TIMEOUT_MS = 30_000;

/**
 * 워커에게는 **바깥 예산보다 적게** 준다.
 *
 * 예전에는 둘이 같았다(`timeoutS: timeoutMs / 1000`). 그래서 워커의 내부
 * 마감과 이쪽 하드 타임아웃이 같은 순간에 터졌고, 워커가 "시간이 모자라
 * 일부 조사를 생략했습니다" 라며 **답을 정리해 돌려줄 틈이 없었다.**
 * 사용자는 결과 대신 "질문 처리 실패" 만 봤다 — 결정론 경로가 이미
 * 만들어둔 답까지 함께 버려진 것이다.
 *
 * 이 여유는 워커가 문장을 조립하고 직렬화해 stdout 으로 넘기는 데 쓴다.
 */
const WORKER_RESERVE_MS = 5_000;

/** 워커 1개 = 파이썬 프로세스 1개. NDJSON 순차 프로토콜. */
export class WorkerProcess {
  readonly id: number;
  private proc: ChildProcessWithoutNullStreams | null = null;
  private reader: Interface | null = null;
  private pending = new Map<string, Pending>();
  private seq = 0;
  private known = new Set<string>();
  /** **풀이 소유하는 플래그다.** WorkerProcess 는 읽지도 쓰지도 않는다. */
  busy = false;

  constructor(
    id: number,
    private readonly opts: Required<Pick<WorkerOptions, 'pythonBin' | 'cwd'>> &
      Pick<WorkerOptions, 'auditPath'>,
    private readonly logger: Logger,
  ) {
    this.id = id;
  }

  get alive(): boolean {
    return this.proc !== null && !this.proc.killed;
  }

  knows(analysisId: string): boolean {
    return this.known.has(analysisId);
  }

  start(): void {
    const args = ['-X', 'utf8', '-m', 'analyzer.ismsp.chat_worker'];
    if (this.opts.auditPath) args.push('--audit', this.opts.auditPath);

    this.proc = spawn(this.opts.pythonBin, args, {
      cwd: this.opts.cwd,
      env: { ...process.env, PYTHONIOENCODING: 'utf-8', PYTHONUTF8: '1' },
    });

    this.proc.stdout.setEncoding('utf-8');
    this.proc.stderr.setEncoding('utf-8');
    // stdout 은 NDJSON 전용이다. 라이브러리 잡음은 stderr 로만 온다.
    this.proc.stderr.on('data', (chunk: string) =>
      this.logger.debug(`[worker ${this.id}] ${chunk.trimEnd()}`),
    );

    this.reader = createInterface({ input: this.proc.stdout });
    this.reader.on('line', (line) => this.onLine(line));

    // ⚠ 죽은 프로세스의 뒤늦은 이벤트가 **새 프로세스의 요청을 죽이면 안 된다.**
    // 타임아웃으로 워커를 회수하면 kill() 이 곧바로 새 프로세스를 띄우는데,
    // 그 직후 옛 프로세스의 'exit' 가 도착한다. 자기 프로세스가 아직 현재
    // 프로세스일 때만 실패 처리한다.
    const own = this.proc;

    own.on('error', (error) => {
      this.logger.error(`worker ${this.id} spawn failed: ${error.message}`);
      if (this.proc !== own) return;
      this.failAll(new Error(`CHAT_WORKER_SPAWN_FAILED: ${error.message}`));
    });

    own.on('exit', (code) => {
      this.logger.warn(`worker ${this.id} exited (${code})`);
      if (this.proc !== own) return;
      this.failAll(new Error(`worker ${this.id} exited`));
      this.known.clear();
      this.proc = null;
    });
  }

  private onLine(line: string): void {
    const text = line.trim();
    if (!text) return;

    let message: Record<string, unknown>;
    try {
      message = JSON.parse(text) as Record<string, unknown>;
    } catch {
      this.logger.warn(`[worker ${this.id}] bad line: ${text.slice(0, 120)}`);
      return;
    }

    const id = String(message.id ?? '');
    const waiter = this.pending.get(id);
    if (!waiter) return;

    // 진행 이벤트는 여러 줄로 오고, 마지막에 최종 응답이 온다.
    if (typeof message.event === 'string') {
      waiter.onEvent?.({
        event: message.event,
        payload: (message.payload ?? {}) as Record<string, unknown>,
      });
      return;
    }

    clearTimeout(waiter.timer);
    this.pending.delete(id);

    if (message.ok === true) {
      waiter.resolve((message.result ?? {}) as Record<string, unknown>);
    } else {
      // 분석 본문을 캐시했다고 표시했는데 워커가 모른다고 하면 캐시가 어긋난
      // 것이다. 다음 요청에서 본문을 다시 보내도록 표시를 지운다.
      if (message.error === 'ANALYSIS_MISSING') this.known.clear();
      waiter.reject(
        new Error(`${message.error ?? 'WORKER_ERROR'}: ${message.detail ?? ''}`),
      );
    }
  }

  send(
    request: WorkerRequest,
    timeoutMs: number,
    onEvent?: (event: WorkerEvent) => void,
  ): Promise<Record<string, unknown>> {
    if (!this.alive) this.start();

    const id = `${this.id}-${++this.seq}`;
    // 분석 본문은 워커가 모를 때만 보낸다. 이후에는 analysisId 로 참조한다.
    const payload: Record<string, unknown> = {
      id,
      question: request.question,
      analysisId: request.analysisId,
      sessionId: request.sessionId,
      userId: request.userId,
      level: request.level,
      shape: request.shape,
      stream: request.stream ?? false,
      timeoutS:
        request.timeoutS
        ?? Math.max(5, (timeoutMs - WORKER_RESERVE_MS) / 1000),
    };
    if (request.cmd) {
      payload.cmd = request.cmd;
    } else if (!this.known.has(request.analysisId)) {
      payload.analysis = request.analysis;
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        // 매달린 요청 하나가 순차 프로토콜을 오염시킨다. 워커를 버린다.
        this.logger.warn(`worker ${this.id} timed out — recycling`);
        this.kill();
        reject(new Error('CHAT_TIMEOUT'));
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer, onEvent });
      if (!request.cmd) this.known.add(request.analysisId);

      try {
        this.proc?.stdin.write(JSON.stringify(payload) + '\n', 'utf-8');
      } catch (error) {
        clearTimeout(timer);
        this.pending.delete(id);
        this.known.delete(request.analysisId);
        reject(error as Error);
      }
    });
  }

  private failAll(reason: Error): void {
    for (const [, waiter] of this.pending) {
      clearTimeout(waiter.timer);
      waiter.reject(reason);
    }
    this.pending.clear();
  }

  kill(): void {
    this.failAll(new Error('worker recycled'));
    this.known.clear();
    try {
      this.proc?.kill('SIGKILL');
    } catch {
      /* 이미 죽었으면 무시 */
    }
    this.reader?.close();
    this.proc = null;
    this.reader = null;
  }
}

@Injectable()
export class ChatWorkerService implements OnModuleDestroy {
  private readonly logger = new Logger(ChatWorkerService.name);
  private readonly workers: WorkerProcess[] = [];
  private readonly queue: Array<() => void> = [];
  private readonly timeoutMs: number;
  private readonly poolSize: number;
  private readonly resolved: Required<
    Pick<WorkerOptions, 'pythonBin' | 'cwd'>
  > &
    Pick<WorkerOptions, 'auditPath'>;

  /**
   * `ConfigService` 는 선택 주입이다 — 이 서비스를 단위 테스트에서
   * `new ChatWorkerService()` 로 직접 만들 수 있어야 하기 때문이다.
   * 설정은 전부 환경변수 하나로 대체 가능하다.
   *
   *   PYTHON_BIN         파이썬 실행 파일 (기본 `python`)
   *   ANALYZER_ROOT      `analyzer` 패키지가 보이는 디렉터리
   *   CHAT_WORKER_POOL   상주 워커 수 (기본 2)
   *   CHAT_TIMEOUT_MS    요청당 하드 타임아웃 (기본 30000)
   *   CHAT_AUDIT_PATH    감사 로그 JSONL 경로
   */
  constructor(@Optional() config?: ConfigService) {
    const read = (key: string): string | undefined =>
      config?.get<string>(key) ?? process.env[key];

    const num = (raw: string | undefined, fallback: number): number => {
      const value = Number(raw);
      return Number.isFinite(value) && value > 0 ? value : fallback;
    };

    this.poolSize = num(read('CHAT_WORKER_POOL'), DEFAULT_POOL);
    this.timeoutMs = num(read('CHAT_TIMEOUT_MS'), DEFAULT_TIMEOUT_MS);

    this.resolved = {
      pythonBin: read('PYTHON_BIN') || 'python',
      cwd: read('ANALYZER_ROOT') || process.cwd(),
      auditPath: read('CHAT_AUDIT_PATH'),
    };
  }

  /**
   * analyzer 루트를 확정한다. `AnalysesService.analyzerRoot()` 가 이미
   * 환경변수 → 상위 디렉터리 탐색 순으로 해결하므로 그 결과를 재사용한다.
   * 워커가 이미 떠 있으면 무시한다 — 프로세스 cwd 는 바꿀 수 없다.
   */
  setRoot(cwd: string): void {
    if (cwd && this.workers.length === 0) this.resolved.cwd = cwd;
  }

  /** 첫 요청에서만 프로세스를 띄운다(지연 기동). */
  private ensurePool(): void {
    while (this.workers.length < Math.max(1, this.poolSize)) {
      this.workers.push(
        new WorkerProcess(this.workers.length, this.resolved, this.logger),
      );
    }
  }

  /**
   * 요청 1건. 워커가 전부 바쁘면 대기열에 들어간다(세마포어).
   *
   * `onEvent` 를 주면 SSE 로 흘릴 진행 이벤트를 받는다. 스트림을 못 받는
   * 클라이언트도 반환값으로 최종 결과를 얻는다.
   */
  async ask(
    request: WorkerRequest,
    onEvent?: (event: WorkerEvent) => void,
  ): Promise<Record<string, unknown>> {
    this.ensurePool();
    const worker = await this.acquire(request.analysisId);
    try {
      return await worker.send(request, this.timeoutMs, onEvent);
    } finally {
      this.release(worker);
    }
  }

  /**
   * 워커 1개를 점유한다.
   *
   * ⚠ `busy` 를 **찾은 즉시, await 하기 전에** 세운다. 예약 시점과 사용
   * 시점 사이에 await 가 하나라도 끼면 다른 요청이 같은 워커를 집어간다.
   * 워커는 요청을 순차 처리하므로 그 경우 느린 요청 뒤에 빠른 요청이
   * 끼어들어 응답 순서가 뒤집힌다.
   */
  private async acquire(analysisId: string): Promise<WorkerProcess> {
    for (;;) {
      // 그 분석을 이미 아는 워커를 먼저 쓴다 — 본문 재전송과 캐시 미스를 줄인다.
      const warm = this.workers.find((w) => !w.busy && w.knows(analysisId));
      const idle = warm ?? this.workers.find((w) => !w.busy);

      if (idle) {
        idle.busy = true;
        return idle;
      }

      // 깨어나도 다른 요청이 먼저 집어갔을 수 있으므로 다시 확인한다.
      await new Promise<void>((resolve) => this.queue.push(resolve));
    }
  }

  private release(worker: WorkerProcess): void {
    worker.busy = false;
    const next = this.queue.shift();
    if (next) next();
  }

  /** 워커별 ping. 배포 후 파이썬 경로·모듈 임포트를 한 번에 확인한다. */
  async health(): Promise<Array<Record<string, unknown>>> {
    this.ensurePool();
    return Promise.all(
      this.workers.map(async (worker, index) => {
        try {
          const result = await worker.send(
            { cmd: 'ping', question: '', analysisId: '', stream: false },
            3_000,
          );
          return { worker: index, alive: worker.alive, result };
        } catch (error) {
          return { worker: index, alive: false, error: String(error) };
        }
      }),
    );
  }

  onModuleDestroy(): void {
    for (const worker of this.workers) worker.kill();
    this.workers.length = 0;
  }
}
