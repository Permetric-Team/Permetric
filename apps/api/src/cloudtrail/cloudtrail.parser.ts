import {
  UsageEvidence,
  UsageEntry,
  decodeMaybeGzip,
  principalName,
} from './usage-sources';

// 하위호환 재노출(기존 임포트 유지)
export type NormalizedUsage = UsageEvidence;

/**
 * CloudTrail 내보내기(.json/.json.gz) → UsageEvidence(FREQUENCY).
 * eventSource→서비스, eventTime→lastUsed, userIdentity.arn→주체. 호출 횟수 집계.
 * 서버(evidence)에서만 동작 — 결정론 판정 코어는 건드리지 않는다.
 */
export function parseCloudTrail(
  raw: Buffer,
  opts: { maskAccountId: boolean },
): UsageEvidence {
  const doc = JSON.parse(decodeMaybeGzip(raw)) as Record<string, any>;
  const records: Array<Record<string, any>> = Array.isArray(doc)
    ? doc
    : doc.Records || [];

  const principals: UsageEvidence['principals'] = {};
  let count = 0;
  for (const ev of records) {
    const source: string = ev.eventSource || '';
    const service = source.replace(/\.amazonaws\.com$/, '') || 'unknown';
    const when: string | null = ev.eventTime || null;
    let name = principalName((ev.userIdentity || {}).arn || '') ||
      (ev.userIdentity || {}).userName ||
      'unknown';
    if (opts.maskAccountId) name = name.replace(/\d{12}/g, 'ACCT');
    const p = (principals[name] = principals[name] || { services: {} });
    const e: UsageEntry = p.services[service] || {
      state: 'USED',
      count: 0,
      lastUsed: null,
    };
    e.count = (e.count || 0) + 1;
    if (when && (!e.lastUsed || when > e.lastUsed)) e.lastUsed = when;
    p.services[service] = e;
    count += 1;
  }
  return {
    source: 'CLOUDTRAIL',
    signalType: 'FREQUENCY',
    window: { days: null },
    recordCount: count,
    principals,
  };
}
