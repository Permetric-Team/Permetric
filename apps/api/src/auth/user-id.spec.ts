/**
 * 사용자 식별자 — **같은 사람은 항상 같은 ID.**
 *
 * 무엇이 잘못됐었나:
 *   로그인마다 난수 ID 를 발급했고 세션 수명은 15분이었다. 같은 사람이
 *   다시 로그인하면 다른 사람이 됐고, 그 순간 분석 이력을 잃었다.
 *   레포 목록이 "미분석" 으로 되돌아간 진짜 이유 중 하나다.
 */
import { stableUserId } from './user-id';

describe('stableUserId', () => {
  it('같은 사람은 몇 번을 호출해도 같은 ID', () => {
    expect(stableUserId(12345, 'wooyuel')).toBe(stableUserId(12345, 'wooyuel'));
  });

  it('다른 사람은 다른 ID', () => {
    expect(stableUserId(12345, 'wooyuel')).not.toBe(
      stableUserId(67890, 'someone'),
    );
  });

  it('GitHub 사용자명이 바뀌어도 이력을 잃지 않는다', () => {
    // 숫자 ID 가 있으면 그것만 본다.
    expect(stableUserId(12345, 'old-name')).toBe(
      stableUserId(12345, 'new-name'),
    );
  });

  it('숫자 ID 가 없으면 사용자명으로 잇는다', () => {
    expect(stableUserId(null, 'wooyuel')).toBe(stableUserId(undefined, 'wooyuel'));
  });

  it('사용자명 대소문자·공백은 같은 사람으로 본다', () => {
    expect(stableUserId(null, 'WooYuel')).toBe(stableUserId(null, ' wooyuel '));
  });

  it('숫자 ID 사용자와 같은 이름의 사용자명 사용자를 섞지 않는다', () => {
    // `gh:` / `login:` 접두사가 두 이름공간을 가른다.
    expect(stableUserId('wooyuel', 'wooyuel')).not.toBe(
      stableUserId(null, 'wooyuel'),
    );
  });

  it('원래 값을 되돌릴 수 없다', () => {
    // ID 가 곧 개인정보가 되지 않도록 — 저장소·로그에 남는 값이다.
    const id = stableUserId(12345, 'wooyuel');
    expect(id.startsWith('usr_')).toBe(true);
    expect(id).not.toContain('wooyuel');
    expect(id).not.toContain('12345');
  });

  it('형식은 usr_ + 16자리 hex', () => {
    expect(stableUserId(1, 'a')).toMatch(/^usr_[0-9a-f]{16}$/);
  });
});
