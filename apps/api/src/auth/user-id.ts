import { createHash } from 'crypto';

/**
 * 사용자 식별자를 **로그인할 때마다 새로 만들지 않는다.**
 *
 * 무엇이 잘못됐었나:
 *   `userId: \`usr_${randomBytes(8).toString('hex')}\`` — 로그인마다 난수였다.
 *   세션 수명이 15분이므로, 같은 사람이 오늘 세 번 로그인하면 사용자가
 *   세 명이 된다. 실제로 분석 9건이 서로 다른 ID 7개에 흩어져 있었다.
 *
 *   그래서 "내가 분석한 레포" 가 15분 뒤에는 남의 것이 된다. 목록은 다시
 *   "미분석" 으로 돌아가고, 사용자는 자기가 한 일을 잃는다.
 *
 * 왜 해시인가:
 *   GitHub 로그인 이름을 그대로 쓰면 ID 가 곧 개인정보가 된다. 저장소·로그에
 *   남는 값은 되돌릴 수 없는 편이 낫다(감사 로그도 같은 이유로 해시를 쓴다).
 *
 * 왜 숫자 ID 를 먼저 보는가:
 *   GitHub 사용자명은 **바뀔 수 있다.** 이름이 바뀌면 그 사람의 분석 이력이
 *   통째로 사라지므로, 바뀌지 않는 숫자 ID 를 우선한다.
 */
export function stableUserId(
  githubUserId: string | number | null | undefined,
  githubLogin: string,
): string {
  const key =
    githubUserId != null && String(githubUserId).trim() !== ''
      ? `gh:${String(githubUserId).trim()}`
      // 사용자명은 대소문자를 구분하지 않는다 — 같은 사람이 두 명이 되면 안 된다.
      : `login:${(githubLogin || '').trim().toLowerCase()}`;

  return `usr_${createHash('sha256').update(key).digest('hex').slice(0, 16)}`;
}
