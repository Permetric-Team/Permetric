/**
 * usage 증적 판별 — **증적이 없는데 충족으로 판정되지 않게 한다.**
 *
 * 무엇이 잘못됐었나:
 *   API가 `report.unused_permissions ?? null`을 매퍼에 넘겼다. 엔진은 usage가 없어도
 *   (또는 usage가 있어도 분석 대상과 매칭되지 않아도) `[]`를 내보내는데, `??`는 `[]`를
 *   걸러내지 못한다. 매퍼는 `[]`를 "usage를 분석했고 위험 0건"으로 읽어 2.5.6(접근권한
 *   검토)을 SATISFIED로 판정했다 — 아무것도 검토하지 않았는데 충족이라고 보고한 것이다.
 *
 * 이 파일이 고정하는 네 가지:
 *   NOT_PROVIDED · UNMATCHED → 매퍼 입력 null (입력 부족, fail-closed)
 *   NO_RISK                  → 매퍼 입력 [] 또는 항목 배열 (충족 가능)
 *   RISK_FOUND               → 매퍼 입력 항목 배열 (검토 필요)
 * 그리고 매퍼 입력이 null 또는 객체 배열이 아니면 안 된다(예전 500 재발 방지).
 */
import { resolveUsageEvidence } from './usage-evidence';

const manifest = (matched: string[], unmatched: string[] = []) => ({
  source: 'CLOUDTRAIL',
  signalType: 'FREQUENCY',
  asOf: '2026-11-01T00:00:00Z',
  window: { days: 90 },
  gradeVer: 'usage-grade/1',
  matched,
  unmatched,
});

const item = (removalPriority: string, over: Record<string, unknown> = {}) => ({
  principal: 'aws_iam_role.data_pipeline',
  service: 's3',
  action: null,
  resource: '*',
  state: removalPriority === 'KEEP' ? 'USED' : 'UNUSED',
  usageCount: removalPriority === 'KEEP' ? 120 : 0,
  lastUsed: null,
  grade: removalPriority === 'KEEP' ? 'High' : 'Unused',
  signalType: 'FREQUENCY',
  source: 'CLOUDTRAIL',
  matchConfidence: 'NAME',
  removalPriority,
  riskFinding: null,
  usageMatched: true,
  description: 'x',
  ...over,
});

describe('resolveUsageEvidence — 사용 기록이 제공되지 않은 경우', () => {
  it('STATIC 분석(엔진이 [] 와 null 을 내보냄)은 null — 이전에는 [] 가 그대로 넘어갔다', () => {
    const r = resolveUsageEvidence({ unused_permissions: [], usage_manifest: null });
    expect(r.state).toBe('NOT_PROVIDED');
    expect(r.mapperInput).toBeNull();
  });

  it('필드 자체가 없어도 null', () => {
    expect(resolveUsageEvidence({}).mapperInput).toBeNull();
    expect(resolveUsageEvidence({ unused_permissions: [] }).state).toBe('NOT_PROVIDED');
  });

  it('report 가 비어 있거나 객체가 아니어도 죽지 않고 null', () => {
    for (const bad of [null, undefined, 'x', 42, [], true]) {
      const r = resolveUsageEvidence(bad);
      expect(r.state).toBe('NOT_PROVIDED');
      expect(r.mapperInput).toBeNull();
    }
  });
});

describe('resolveUsageEvidence — 사용 기록은 있으나 분석 대상과 매칭되지 않는 경우', () => {
  it('manifest 는 있고 matched 가 비어 있으면 null (이전에는 [] 로 SATISFIED)', () => {
    const r = resolveUsageEvidence({
      unused_permissions: [],
      usage_manifest: manifest([], ['aws_iam_role.a', 'aws_iam_role.b']),
    });
    expect(r.state).toBe('UNMATCHED');
    expect(r.mapperInput).toBeNull();
  });

  it('matched 필드가 없거나 배열이 아닌 manifest 도 검토한 것이 없으므로 null', () => {
    for (const m of [{}, { matched: null }, { matched: 'a' }, { matched: {} }]) {
      const r = resolveUsageEvidence({ unused_permissions: [], usage_manifest: m });
      expect(r.state).toBe('UNMATCHED');
      expect(r.mapperInput).toBeNull();
    }
  });
});

describe('resolveUsageEvidence — 유효한 사용 기록을 분석했고 위험 신호가 없는 경우', () => {
  it('매칭 주체가 있고 항목이 전부 KEEP 이면 항목 배열을 그대로 넘긴다', () => {
    const items = [item('KEEP'), item('KEEP', { service: 'glue' })];
    const r = resolveUsageEvidence({
      unused_permissions: items,
      usage_manifest: manifest(['aws_iam_role.data_pipeline']),
    });
    expect(r.state).toBe('NO_RISK');
    expect(r.mapperInput).toEqual(items);
  });

  it('매칭 주체가 있고 항목이 0개면 null 이 아니라 [] (유효 증적 + 위험 0건)', () => {
    const r = resolveUsageEvidence({
      unused_permissions: [],
      usage_manifest: manifest(['aws_iam_role.data_pipeline']),
    });
    expect(r.state).toBe('NO_RISK');
    expect(r.mapperInput).toEqual([]);
  });

  it('일부만 매칭돼도(unmatched 존재) 매칭된 주체가 있으면 유효 증적', () => {
    const r = resolveUsageEvidence({
      unused_permissions: [item('KEEP')],
      usage_manifest: manifest(['aws_iam_role.data_pipeline'], ['aws_iam_role.other']),
    });
    expect(r.state).toBe('NO_RISK');
  });
});

describe('resolveUsageEvidence — 유효한 사용 기록에서 미사용·과다 권한 위험이 확인된 경우', () => {
  it('CRITICAL_REMOVE / REVIEW / SCOPE_DOWN 각각 위험으로 판별한다', () => {
    for (const p of ['CRITICAL_REMOVE', 'REVIEW', 'SCOPE_DOWN']) {
      const items = [item('KEEP'), item(p, { service: 'lambda' })];
      const r = resolveUsageEvidence({
        unused_permissions: items,
        usage_manifest: manifest(['aws_iam_role.data_pipeline']),
      });
      expect(r.state).toBe('RISK_FOUND');
      expect(r.mapperInput).toEqual(items);
    }
  });
});

describe('resolveUsageEvidence — 기존 저장 분석 호환(usage_manifest 필드가 없는 이전 버전)', () => {
  it('항목이 있으면 매칭 주체가 있었다는 뜻이므로 유효 증적으로 본다', () => {
    const risky = resolveUsageEvidence({ unused_permissions: [item('REVIEW')] });
    expect(risky.state).toBe('RISK_FOUND');
    const clean = resolveUsageEvidence({ unused_permissions: [item('KEEP')] });
    expect(clean.state).toBe('NO_RISK');
  });
});

describe('resolveUsageEvidence — HTTP 500 재발 방지(매퍼 입력의 형태)', () => {
  const weird: unknown[] = [
    // 예전 500 의 원인: 매칭 요약 객체를 unused_permissions 자리에 넘긴 경우
    { unused_permissions: manifest(['a']), usage_manifest: manifest(['a']) },
    { unused_permissions: 'CLOUDTRAIL', usage_manifest: manifest(['a']) },
    { unused_permissions: ['CLOUDTRAIL', 'ACCESS_ADVISOR'], usage_manifest: manifest(['a']) },
    { unused_permissions: [null, 1, 'x', [], item('KEEP')], usage_manifest: manifest(['a']) },
    { unused_permissions: null, usage_manifest: manifest(['a']) },
    { unused_permissions: [], usage_manifest: 'str' },
    { unused_permissions: [], usage_manifest: [] },
  ];

  it('어떤 입력에서도 던지지 않고, 반환값은 null 또는 "객체만 담은 배열"이다', () => {
    for (const rep of weird) {
      let r: ReturnType<typeof resolveUsageEvidence> | undefined;
      expect(() => {
        r = resolveUsageEvidence(rep);
      }).not.toThrow();
      const input = (r as ReturnType<typeof resolveUsageEvidence>).mapperInput;
      if (input !== null) {
        expect(Array.isArray(input)).toBe(true);
        for (const el of input) {
          expect(typeof el).toBe('object');
          expect(el === null).toBe(false);
          expect(Array.isArray(el)).toBe(false);
        }
      }
    }
  });

  it('요약 객체·문자열 배열은 항목으로 취급하지 않는다(요소가 걸러져 fail-closed)', () => {
    const a = resolveUsageEvidence({ unused_permissions: manifest(['a']), usage_manifest: null });
    expect(a.mapperInput).toBeNull();
    const b = resolveUsageEvidence({ unused_permissions: ['x', 'y'], usage_manifest: null });
    expect(b.mapperInput).toBeNull();
    const c = resolveUsageEvidence({
      unused_permissions: [null, 'x', item('REVIEW')],
      usage_manifest: manifest(['a']),
    });
    expect(c.mapperInput).toHaveLength(1);
  });

  it('manifest 가 "매칭 있음"이라 해도 unused_permissions 가 읽을 수 없으면 충족 근거가 아니다', () => {
    const m = manifest(['a']);
    for (const bad of [undefined, null, 'x', {}, m, ['x', 'y'], [null, 1]]) {
      const r = resolveUsageEvidence({ unused_permissions: bad, usage_manifest: m });
      expect(r.state).toBe('NOT_PROVIDED');
      expect(r.mapperInput).toBeNull();
    }
  });

  it('입력 report 를 변경하지 않는다(결정론·재조회 안전)', () => {
    const rep = {
      unused_permissions: [item('KEEP'), item('REVIEW')],
      usage_manifest: manifest(['a'], ['b']),
    };
    const before = JSON.stringify(rep);
    resolveUsageEvidence(rep);
    resolveUsageEvidence(rep);
    expect(JSON.stringify(rep)).toBe(before);
  });
});
