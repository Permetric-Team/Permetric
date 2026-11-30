import { gunzipSync } from 'zlib';

export interface UsageEntry {
  state?: 'USED' | 'UNUSED';
  count: number | null;
  lastUsed: string | null;
}
export interface UsageEvidence {
  source: 'CLOUDTRAIL' | 'ACCESS_ADVISOR' | 'ACCESS_ANALYZER';
  signalType: 'FREQUENCY' | 'RECENCY' | 'PRESENCE';
  window: { days: number | null };
  recordCount: number;
  principals: Record<
    string,
    { services: Record<string, UsageEntry>; allUnused?: boolean }
  >;
}

export type UsageSource = UsageEvidence['source'];

/** .json / .json.gz 자동 처리 후 문자열. */
export function decodeMaybeGzip(raw: Buffer): string {
  const gz = raw.length > 2 && raw[0] === 0x1f && raw[1] === 0x8b;
  return (gz ? gunzipSync(raw) : raw).toString('utf-8');
}

/** IAM ARN → 역할/사용자 이름(assumed-role / role / user). */
export function principalName(arn: string): string {
  if (!arn) return '';
  let m = arn.match(/assumed-role\/([^/]+)/);
  if (m) return m[1];
  m = arn.match(/:role\/([^/]+)/);
  if (m) return m[1];
  m = arn.match(/:user\/([^/]+)/);
  if (m) return m[1];
  return arn.split('/').pop() || arn;
}

function mask(name: string, on: boolean): string {
  return on ? name.replace(/\d{12}/g, 'ACCT') : name;
}

/**
 * Access Advisor(GetServiceLastAccessedDetails) → UsageEvidence(RECENCY).
 * 허용 형식: (a) 다중 엔티티 래퍼 { entities:[{arn, servicesLastAccessed}] }
 *          (b) 단일 엔티티 raw { ServicesLastAccessed:[...] }(주체는 LastAuthenticatedEntity에서 추정)
 * 호출 횟수 없음 → count=null. LastAuthenticated 부재/TotalAuthenticatedEntities=0 → UNUSED.
 */
export function parseAccessAdvisor(
  raw: Buffer,
  opts: { maskAccountId: boolean },
): UsageEvidence {
  const doc = JSON.parse(decodeMaybeGzip(raw)) as Record<string, any>;
  const entities: Array<Record<string, any>> = Array.isArray(doc.entities)
    ? doc.entities
    : doc.ServicesLastAccessed
      ? [{ arn: doc.arn || doc.Arn || '', servicesLastAccessed: doc.ServicesLastAccessed }]
      : [];

  const principals: UsageEvidence['principals'] = {};
  let count = 0;
  for (const ent of entities) {
    const list: Array<Record<string, any>> =
      ent.servicesLastAccessed || ent.ServicesLastAccessed || [];
    let arn: string = ent.arn || ent.Arn || '';
    if (!arn) {
      const used = list.find((s) => s.LastAuthenticatedEntity);
      arn = used?.LastAuthenticatedEntity || '';
    }
    const name = mask(principalName(arn) || 'unknown', opts.maskAccountId);
    const services: Record<string, UsageEntry> = {};
    for (const s of list) {
      const svc = s.ServiceNamespace || s.serviceNamespace;
      if (!svc) continue;
      const last = s.LastAuthenticated || s.lastAuthenticated || null;
      const total =
        s.TotalAuthenticatedEntities ?? s.totalAuthenticatedEntities ?? (last ? 1 : 0);
      services[svc] = {
        state: last || total > 0 ? 'USED' : 'UNUSED',
        count: null,
        lastUsed: last,
      };
      count += 1;
    }
    principals[name] = { services };
  }
  return {
    source: 'ACCESS_ADVISOR',
    signalType: 'RECENCY',
    window: { days: null },
    recordCount: count,
    principals,
  };
}

/**
 * Access Analyzer unused access findings → UsageEvidence(PRESENCE).
 * UnusedPermission → 해당 serviceNamespace = UNUSED. UnusedIAMRole → 역할 전체 미사용(allUnused).
 * 미사용 목록에 없는 부여 권한은 하위(compute_unused)에서 '사용 추정'으로 처리.
 */
export function parseAccessAnalyzer(
  raw: Buffer,
  opts: { maskAccountId: boolean },
): UsageEvidence {
  const doc = JSON.parse(decodeMaybeGzip(raw)) as Record<string, any>;
  const findings: Array<Record<string, any>> = doc.findings || doc.Findings || [];
  const principals: UsageEvidence['principals'] = {};
  let count = 0;
  for (const f of findings) {
    const ftype: string = f.findingType || f.type || '';
    const resource: string = f.resource || f.resourceArn || f.Resource || '';
    const name = mask(principalName(resource), opts.maskAccountId);
    if (!name) continue;
    const p = (principals[name] = principals[name] || { services: {} });
    if (ftype === 'UnusedIAMRole') {
      p.allUnused = true;
      count += 1;
      continue;
    }
    const details: Array<Record<string, any>> = f.findingDetails || f.details || [];
    for (const d of details) {
      const up = d.unusedPermissionDetails || d.UnusedPermissionDetails;
      if (!up) continue;
      const svc = up.serviceNamespace || up.ServiceNamespace;
      if (!svc) continue;
      p.services[svc] = {
        state: 'UNUSED',
        count: null,
        lastUsed: up.lastAccessed || up.LastAccessed || null,
      };
      count += 1;
    }
  }
  return {
    source: 'ACCESS_ANALYZER',
    signalType: 'PRESENCE',
    window: { days: null },
    recordCount: count,
    principals,
  };
}
