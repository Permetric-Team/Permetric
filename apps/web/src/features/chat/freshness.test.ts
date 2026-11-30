/**
 * 채팅 답변의 **근거 나이 표시**.
 *
 * 무엇이 잘못됐었나:
 *   레포가 바뀌었다는 배너는 결과 화면 맨 위에만 있었다. 채팅 패널은
 *   저장된 옛 분석으로 답하면서 그 사실을 한 마디도 하지 않았다.
 *   사용자는 "지금 제일 위험한 게 뭐야?" 라고 물었는데 옛날 답을 받았다.
 *
 *   더 나쁜 쪽은 **확인조차 못 한 경우**였다. GitHub App 이 없으면
 *   `isStale: false` 가 나갔고, 화면은 조용했다. 검사하지 않은 것을
 *   안전하다고 보고하는 것 — 이 제품이 가장 하지 않기로 한 일이다.
 *
 * 이 시험이 고정하는 것:
 *   ① 최신이면 아무 말도 하지 않는다(조용한 것이 기본)
 *   ② 바뀌었으면 말한다
 *   ③ **확인하지 못했으면 그 사실을 말한다** — 최신인 척하지 않는다
 */
import { describe, expect, it } from 'vitest';

import {
  stalenessUnknownKo,
  type Staleness,
} from '../../shared/hooks/use-analysis-results';
import { freshnessNoteOf } from './freshness';

function make(over: Partial<Staleness>): Staleness {
  return {
    analyzedCommit: 'abc1234def',
    repoCurrentCommit: null,
    isStale: false,
    commitsBehind: null,
    checked: true,
    reason: 'OK',
    ...over,
  };
}

describe('freshnessNoteOf', () => {
  it('최신이면 아무 말도 하지 않는다', () => {
    expect(freshnessNoteOf(make({}))).toBeUndefined();
  });

  it('신선도 정보가 없으면 아무 말도 하지 않는다', () => {
    expect(freshnessNoteOf(undefined)).toBeUndefined();
    expect(freshnessNoteOf(null)).toBeUndefined();
  });

  it('레포가 바뀌었으면 말한다', () => {
    const note = freshnessNoteOf(
      make({ isStale: true, repoCurrentCommit: 'zzz9999' }),
    );
    expect(note).toBeTruthy();
    expect(note).toContain('변경');
  });

  it('확인하지 못했으면 최신인 척하지 않는다', () => {
    for (const reason of ['NO_INSTALLATION', 'LOOKUP_FAILED', 'NO_COMMIT'] as const) {
      const note = freshnessNoteOf(make({ checked: false, reason }));
      expect(note, reason).toBeTruthy();
      expect(note, reason).toContain('확인하지 못했');
    }
  });

  it('분석이 아직 안 끝난 경우는 알릴 것이 아니다', () => {
    // 진행 화면이 이미 상태를 보여주고 있다. 채팅에서 또 말하면 잡음이다.
    expect(
      freshnessNoteOf(make({ checked: false, reason: 'NOT_COMPLETED' })),
    ).toBeUndefined();
  });

  it('확인 실패 사유마다 서로 다른 문구를 준다', () => {
    const texts = new Set(
      (['NO_INSTALLATION', 'LOOKUP_FAILED', 'NO_COMMIT'] as const).map(
        stalenessUnknownKo,
      ),
    );
    expect(texts.size).toBe(3);
  });
});
