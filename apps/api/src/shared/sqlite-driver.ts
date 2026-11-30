/**
 * SQLite 드라이버 선택 — **한 군데서만 정한다.**
 *
 * 왜 공용 모듈인가:
 *   저장소가 둘(분석 이력·세션)인데 드라이버 선택 코드가 각자 복사돼 있었다.
 *   그래서 분석 이력 쪽만 고쳤을 때 세션 쪽은 그대로 실패했다 —
 *   `[SessionStore] SQLite 초기화 실패 — 인메모리 전용`.
 *   같은 결정이 두 군데 있으면 반드시 한쪽만 고치게 된다.
 *
 * 왜 내장을 먼저 보는가:
 *   `better-sqlite3` 는 Node 버전마다 맞는 네이티브 바이너리가 필요하다.
 *   미리 만들어진 것이 없으면 Visual Studio 로 직접 컴파일해야 하는데,
 *   실제로 Node 24 + VS 미설치 환경에서 설치가 실패했다. 그러면 저장이
 *   **조용히** 꺼지고 재시작마다 이력이 사라진다 — 사용자는 그것을
 *   "분석한 적 없음" 으로 본다.
 *
 *   `node:sqlite`(Node 22.5+ 내장)는 설치할 것이 없으므로 그 실패 자체가
 *   일어날 수 없다.
 */

/** 두 드라이버의 공통 최소 인터페이스. 차이를 여기서 흡수한다. */
export interface SqliteDb {
  close(): void;
  exec(sql: string): void;
  prepare(sql: string): {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    run(...args: any[]): unknown;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    all(...args: any[]): any[];
  };
}

/** 어떤 드라이버로 열렸는지. 로그·진단·시험에 쓴다. */
export type SqliteDriver = 'node:sqlite' | 'better-sqlite3' | 'none';

export interface OpenedDb {
  db: SqliteDb;
  driver: SqliteDriver;
}

/**
 * 쓸 수 있는 드라이버로 DB 를 연다. 둘 다 없으면 `null`.
 *
 * 호출부는 `null` 을 **조용히 무시하지 말고** 반드시 경고를 남겨야 한다.
 * 저장이 꺼진 것을 사용자가 모르면, 사라진 이력을 "원래 없던 것" 으로
 * 오해하게 된다.
 */
export function openSqlite(file: string): OpenedDb | null {
  // ① Node 내장. 설치·컴파일이 필요 없으므로 가장 먼저 본다.
  try {
    // eslint-disable-next-line @typescript-eslint/no-var-requires, @typescript-eslint/no-require-imports
    const { DatabaseSync } = require('node:sqlite');
    if (DatabaseSync) {
      return { db: new DatabaseSync(file) as SqliteDb, driver: 'node:sqlite' };
    }
  } catch {
    // Node 22.5 미만 — 아래로 내려간다.
  }

  // ② 네이티브 모듈. 빌드돼 있을 때만 로드된다.
  try {
    // eslint-disable-next-line @typescript-eslint/no-var-requires, @typescript-eslint/no-require-imports
    const Database = require('better-sqlite3');
    return { db: new Database(file) as SqliteDb, driver: 'better-sqlite3' };
  } catch {
    return null;
  }
}
