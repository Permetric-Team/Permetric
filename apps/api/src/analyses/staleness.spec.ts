/**
 * 신선도 판단 — **확인하지 못한 것을 최신이라고 말하지 않는다.**
 *
 * 무엇이 잘못됐었나:
 *   `computeStaleness` 는 확인할 수 없는 경우(GitHub App 미연결, 조회 실패,
 *   커밋 미기록)에 전부 `isStale: false` 를 돌려줬다. 화면은 조용했고,
 *   사용자는 분석이 최신인 줄 알았다. 실제로는 **아무도 확인하지 않았다.**
 *
 *   개발 모드(installationId = 0)로 돌리는 동안에는 이 경로만 탔다.
 *   즉 레포를 아무리 고쳐도 경고가 뜰 수 없는 상태였다.
 *
 *   검사하지 않은 것을 안전하다고 보고하는 것 — 보안 도구에서 가장
 *   위험한 거짓말이고, 이 제품이 하지 않기로 한 일이다(CONFIRMED 는
 *   증명된 것만).
 */
import {
  checkedStaleness,
  stalenessBlocker,
  unknownStaleness,
  type StalenessInput,
} from './staleness';

function rec(over: Partial<StalenessInput> = {}): StalenessInput {
  return {
    status: 'COMPLETED',
    commitSha: 'abc1234',
    installationId: 42,
    ...over,
  };
}

describe('stalenessBlocker', () => {
  it('확인할 수 있는 상태면 막지 않는다', () => {
    expect(stalenessBlocker(rec())).toBeNull();
  });

  it('분석이 안 끝났으면 비교할 기준이 없다', () => {
    for (const status of ['FETCHING', 'DETECTION', 'FAILED', 'CANCELED']) {
      expect(stalenessBlocker(rec({ status }))).toBe('NOT_COMPLETED');
    }
  });

  it('분석 시점 커밋이 없으면 비교 자체가 불가능하다', () => {
    expect(stalenessBlocker(rec({ commitSha: '' }))).toBe('NO_COMMIT');
  });

  it('GitHub App 이 없으면(개발 모드 포함) 물어볼 곳이 없다', () => {
    expect(stalenessBlocker(rec({ installationId: 0 }))).toBe('NO_INSTALLATION');
  });

  it('가장 근본적인 결격을 먼저 보고한다', () => {
    // 셋 다 결격일 때 "커밋이 없다" 보다 "아직 안 끝났다" 가 사용자에게 맞다.
    expect(
      stalenessBlocker({ status: 'FETCHING', commitSha: '', installationId: 0 }),
    ).toBe('NOT_COMPLETED');
  });
});

describe('unknownStaleness', () => {
  it('확인하지 못했음을 숨기지 않는다', () => {
    const s = unknownStaleness('abc1234', 'NO_INSTALLATION');
    expect(s.checked).toBe(false);
    expect(s.reason).toBe('NO_INSTALLATION');
  });

  it('isStale 은 false 지만 그것은 "최신" 이 아니라 "모름" 이다', () => {
    // 소비자는 checked 를 먼저 봐야 한다. 이 시험은 그 계약을 문서화한다.
    const s = unknownStaleness('abc1234', 'LOOKUP_FAILED');
    expect(s.isStale).toBe(false);
    expect(s.checked).toBe(false);
    expect(s.repoCurrentCommit).toBeNull();
  });
});

describe('checkedStaleness', () => {
  it('커밋이 같으면 최신이다', () => {
    const s = checkedStaleness('abc1234', 'abc1234');
    expect(s).toMatchObject({ isStale: false, checked: true, reason: 'OK' });
  });

  it('커밋이 다르면 오래된 것이다', () => {
    const s = checkedStaleness('abc1234', 'zzz9999');
    expect(s).toMatchObject({
      isStale: true,
      checked: true,
      reason: 'OK',
      repoCurrentCommit: 'zzz9999',
    });
  });

  it('확인한 결과에는 항상 현재 커밋이 실린다', () => {
    // 사용자가 "무엇과 비교했는지" 볼 수 있어야 배너를 신뢰한다.
    expect(checkedStaleness('a', 'b').repoCurrentCommit).toBe('b');
  });
});
