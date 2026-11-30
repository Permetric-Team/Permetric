import {
  stalenessUnknownKo,
  type Staleness,
} from '../../shared/hooks/use-analysis-results';

/**
 * 채팅 답변 아래에 붙일 **근거 나이** 한 줄. 문제가 없으면 `undefined` —
 * 조용한 것이 기본이다.
 *
 * 왜 채팅에도 필요한가:
 *   답변은 저장된 분석 결과만 보고 만들어진다. 그 사이 레포가 바뀌었으면
 *   답도 옛것이다. 그런데 그 경고는 결과 화면 맨 위에만 있었고, 채팅을
 *   열어놓은 사용자 눈에는 들어오지 않았다.
 *
 * **확인하지 못한 것과 최신인 것을 구분한다.**
 *   둘을 뭉개면 확인조차 못 한 분석이 최신인 것처럼 읽힌다. 검사하지 않은
 *   것을 안전하다고 보고하지 않는다.
 */
export function freshnessNoteOf(
  stale?: Staleness | null,
): string | undefined {
  if (!stale) return undefined;

  if (stale.checked && stale.isStale) {
    return '이 답변은 분석 시점 기준이에요. 그 뒤로 레포지토리가 변경됐으니 재분석 후 다시 물어봐 주세요.';
  }

  // 분석이 아직 안 끝난 경우는 진행 화면이 이미 보여준다 — 여기서 또 말하면 잡음.
  if (!stale.checked && stale.reason !== 'NOT_COMPLETED') {
    return `이 답변은 분석 시점 기준이에요. ${stalenessUnknownKo(stale.reason)}`;
  }

  return undefined;
}
