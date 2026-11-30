import { firstValueFrom } from 'rxjs';
import fixture from './fixtures/flowdesk-path-report.json';
import { projectAttackGraph, projectChokepoints } from './attack-paths';
import { AnalysesService } from './analyses.service';

const clone = () => JSON.parse(JSON.stringify(fixture));
const fork = () => ({
  graph: { nodes: ['role.caller', 'res:a', 'res:b'].map(id => ({ id, kind: 'resource', label: id })),
    edges: ['a', 'b'].map(r => ({ src: 'role.caller', dst: 'res:' + r, kind: 'ESCALATES_TO', justification: 'PRIVESC-POLICY:CONFIRMED' })) },
  findings: [{ id: 'grant', rule: 'PRIVESC-POLICY', principal: 'role.caller', resources: ['a', 'b'], tier: 'CONFIRMED', chokepoint: true, verification: { status: 'VERIFIED' } }],
});

describe('engine technique paths', () => {
  it('reproduces the captured 5-vs-6 cause and excludes existing administrator possession', () => {
    const report = clone();
    expect(report.findings.filter((f: { chokepoint: boolean }) => f.chokepoint)).toHaveLength(6);
    const graph = projectAttackGraph(report);
    expect(graph.paths).toHaveLength(5);
    expect(graph.paths.filter(p => p.tier === 'CONFIRMED')).toHaveLength(3);
    expect(graph.paths.filter(p => p.tier === 'POTENTIAL')).toHaveLength(2);
    expect(graph.paths.every(p => p.techniqueId !== 'ADMIN-WILDCARD')).toBe(true);
    expect(projectChokepoints(graph)).toHaveLength(5);
    expect(graph.edges.filter(e => e.justification.summary.startsWith('ADMIN-WILDCARD:')).every(e => e.capability === 'ALLOWS')).toBe(true);
    expect(report).toEqual(fixture); // Presentation must not change the engine report.
  });

  it('splits a fan-out into real routes instead of inventing an a -> b chain', () => {
    const graph = projectAttackGraph(fork());
    expect(graph.paths).toHaveLength(2);
    for (const p of graph.paths) {
      expect(p.sequence).toHaveLength(2);
      const edge = graph.edges.find(e => e.id === p.edgeIds[0])!;
      expect(p.sequence).toEqual([edge.from, edge.to]);
      expect(p.sequence.every(id => graph.nodes.some(n => n.id === id))).toBe(true);
    }
    const [point] = projectChokepoints(graph);
    expect(point.nodeId).toBe('role.caller');
    expect(point.edgeIds).toHaveLength(2);
    expect(point.brokenConfirmedPaths).toBe(2);
    expect(point.relatedFindingIds).toEqual(['grant']);
    expect(graph.paths.every(p => p.chokePointLeverage === 2)).toBe(true);
  });

  it('does not promote finding inventory verification to proof of a complete path', () => {
    const graph = projectAttackGraph(fork());
    expect(graph.paths.every(p => p.verification === 'unverified' && !p.tierBasis.allEdgesSimPassed)).toBe(true);
  });

  it('deduplicates the same technique/source/target and keeps the strongest tier', () => {
    const report = fork();
    report.findings.push({ ...report.findings[0], id: 'conditional', tier: 'POTENTIAL' });
    const graph = projectAttackGraph(report);
    expect(graph.paths).toHaveLength(2);
    expect(graph.paths.every(p => p.tier === 'CONFIRMED' && p.findingIds.length === 2)).toBe(true);
    expect(graph.paths.every(p => p.findingIds[0] === 'grant')).toBe(true);
  });

  it('keeps stable edge/path IDs regardless of source ordering', () => {
    const report = clone();
    const first = projectAttackGraph(report);
    report.findings.reverse(); report.graph.nodes.reverse(); report.graph.edges.reverse();
    expect(projectAttackGraph(report)).toEqual(first);
  });

  it('does not invent routes when graph endpoints or edges are absent', () => {
    const report = fork();
    report.graph.nodes = report.graph.nodes.filter(n => n.id !== 'res:b');
    expect(projectAttackGraph(report).paths).toHaveLength(1);
    report.graph.edges = [];
    expect(projectAttackGraph(report).paths).toHaveLength(0);
  });

  it('respects the engine AssumeRole target instead of treating resource strings as a chain', () => {
    const report = { graph: { nodes: ['a', 'b'].map(id => ({ id })), edges: [{ src: 'a', dst: 'b', kind: 'CAN_ASSUME' }] },
      findings: [{ id: 'reach', rule: 'REACH-ASSUME-ADMIN', tier: 'POTENTIAL', principal: 'a', resources: ['b'] }] };
    expect(projectAttackGraph(report).paths[0].sequence).toEqual(['a', 'b']);
  });

  it.each(['STATIC', 'RUNTIME_ENHANCED'])('uses one definition for old saved %s results, detail, SSE and chokepoints', async mode => {
    const report = clone();
    const persist = { all: () => [{ id: 'saved', userId: 'owner', mode, status: 'COMPLETED', report,
      findings: report.findings, summary: { privEscPathCount: 999 }, installationId: 0 }], upsert: jest.fn() };
    const service = new AnalysesService({} as never, {} as never, {} as never, persist as never, {} as never);
    const detail = await service.getDetail('saved');
    const event = await firstValueFrom(service.stream('saved'));
    const graph = service.getGraph('saved');
    expect(detail.summary.privEscPathCount).toBe(graph.paths.length);
    expect((event.data as { summary: { privEscPathCount: number } }).summary.privEscPathCount).toBe(graph.paths.length);
    expect(graph.paths).toHaveLength(5);
    const points = service.listChokepoints('saved').items;
    expect(service.getEvidence('saved', 'ADMIN-WILDCARD-4e429e15').chokepoint).toBe(false);
    expect(service.getEvidence('saved', 'PRIVESC-PASSROLE-8b8b44cb').chokepoint).toBe(true);
    expect(points).toHaveLength(new Set(graph.paths.map(p => p.chokePoint)).size);
    expect(points.reduce((n, p) => n + p.brokenConfirmedPaths + p.brokenPotentialPaths, 0)).toBe(graph.paths.length);
    expect(persist.upsert).not.toHaveBeenCalled();
    expect(report).toEqual(fixture);
  });
});
