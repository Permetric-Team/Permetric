import { createHash } from 'crypto';

/** A bounded engine technique route, not arbitrary traversal through every
 * permission edge. Existing administrator possession is not an escalation. */
export const PATH_DEFINITION_VERSION = 'engine-technique-route/v1';
const PATH_RULES = new Set(['REACH-ASSUME-ADMIN', 'PRIVESC-PASSROLE', 'PRIVESC-POLICY']);
type Row = Record<string, unknown>;
const row = (v: unknown): Row => v && typeof v === 'object' ? v as Row : {};
const rows = (v: unknown): Row[] => Array.isArray(v) ? v.map(row) : [];
const strings = (v: unknown): string[] => Array.isArray(v) ? v.filter((s): s is string => typeof s === 'string') : [];
const stableId = (prefix: string, values: string[]) => prefix + createHash('sha256').update(JSON.stringify(values)).digest('hex').slice(0, 24);
const compare = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;

export function projectAttackGraph(value: unknown) {
  const report = row(value);
  const graph = row(report.graph);
  const nodeMap = new Map<string, { id: string; kind: string; label: string; meta: unknown }>();
  for (const n of rows(graph.nodes)) {
    if (typeof n.id !== 'string') continue;
    nodeMap.set(n.id, { id: n.id, kind: String(n.kind || 'resource'), label: String(n.label ?? n.id), meta: n.meta || {} });
  }
  const nodes = [...nodeMap.values()].sort((a, b) => compare(a.id, b.id));
  const edgeMap = new Map<string, { id: string; from: string; to: string; capability: string; justification: { summary: string } }>();
  for (const e of rows(graph.edges)) {
    if (typeof e.src !== 'string' || typeof e.dst !== 'string' || !nodeMap.has(e.src) || !nodeMap.has(e.dst)) continue;
    // Normalize the old renderer's ADMIN-WILDCARD edge label without modifying
    // the stored report or the engine's finding/tier.
    const summary = String(e.justification || '');
    const capability = e.kind === 'ESCALATES_TO' && summary.startsWith('ADMIN-WILDCARD:') ? 'ALLOWS' : String(e.kind);
    const id = stableId('edge-', [e.src, e.dst, capability]);
    const previous = edgeMap.get(id);
    if (!previous || compare(summary, previous.justification.summary) < 0) {
      edgeMap.set(id, { id, from: e.src, to: e.dst, capability, justification: { summary } });
    }
  }
  const edges = [...edgeMap.values()].sort((a, b) => compare(a.id, b.id));
  type Route = { pathId: string; rule: string; source: string; target: string; targetLabel: string;
    tier: 'CONFIRMED' | 'POTENTIAL'; primaryFindingId: string; findingIds: Set<string>; edgeIds: string[] };
  const routes = new Map<string, Route>();
  for (const f of rows(report.findings)) {
    if (!PATH_RULES.has(String(f.rule)) || typeof f.id !== 'string' || typeof f.principal !== 'string'
        || !nodeMap.has(f.principal) || !['CONFIRMED', 'POTENTIAL'].includes(String(f.tier))) continue;
    const assume = f.rule === 'REACH-ASSUME-ADMIN';
    const targets = new Set(strings(f.resources));
    if (assume && typeof row(f.evidence).target === 'string') targets.add(row(f.evidence).target as string);
    for (const edge of edges) {
      if (edge.from !== f.principal || edge.capability !== (assume ? 'CAN_ASSUME' : 'ESCALATES_TO')) continue;
      const resource = assume ? edge.to : edge.to.startsWith('res:') ? edge.to.slice(4) : '';
      if (!targets.has(resource)) continue;
      const pathId = stableId('path-', [String(f.rule), f.principal, edge.to]);
      const existing = routes.get(pathId);
      if (existing) {
        existing.findingIds.add(f.id);
        if ((f.tier === 'CONFIRMED' && existing.tier === 'POTENTIAL')
            || (f.tier === existing.tier && compare(f.id, existing.primaryFindingId) < 0)) {
          existing.primaryFindingId = f.id;
        }
        if (f.tier === 'CONFIRMED') existing.tier = 'CONFIRMED';
      } else {
        routes.set(pathId, { pathId, rule: String(f.rule), source: f.principal, target: edge.to,
          targetLabel: resource, tier: f.tier as Route['tier'], primaryFindingId: f.id, findingIds: new Set([f.id]), edgeIds: [edge.id] });
      }
    }
  }
  const ordered = [...routes.values()].sort((a, b) => compare(a.pathId, b.pathId));
  const leverage = new Map<string, number>();
  for (const p of ordered) leverage.set(p.source, (leverage.get(p.source) || 0) + 1);
  const paths = ordered.map(p => ({
    pathId: p.pathId, techniqueId: p.rule,
    findingIds: [p.primaryFindingId, ...[...p.findingIds].filter(id => id !== p.primaryFindingId).sort(compare)], edgeIds: p.edgeIds,
    tier: p.tier,
    tierBasis: { confirmed: p.tier === 'CONFIRMED', allEdgesSimPassed: false,
      hasUnresolved: p.tier === 'POTENTIAL', reason: p.tier === 'POTENTIAL' ? 'unevaluable_condition' : null },
    // Action-inventory verification of a finding is not verification of a
    // complete attack route. No path verifier currently supplies such a proof.
    verification: 'unverified', sequence: [p.source, p.target], chokePoint: p.source,
    chokePointLeverage: leverage.get(p.source) || 1,
    blastRadius: { theoretical: [p.targetLabel], actuallyUsed: null },
  }));
  return { nodes, edges, paths };
}

export function projectChokepoints(graph: ReturnType<typeof projectAttackGraph>) {
  const groups = new Map<string, typeof graph.paths>();
  for (const path of graph.paths) {
    const paths = groups.get(path.chokePoint) || [];
    paths.push(path);
    groups.set(path.chokePoint, paths);
  }
  return [...groups.entries()].map(([nodeId, paths]) => {
    const edgeIds = [...new Set(paths.flatMap(p => p.edgeIds))].sort(compare);
    const findingIds = [...new Set(paths.flatMap(p => p.findingIds))].sort(compare);
    const edge = graph.edges.find(e => e.id === edgeIds[0])!;
    return { nodeId, edgeIds, relatedPathIds: paths.map(p => p.pathId).sort(compare),
      edgeId: edge.id, capability: edge.capability,
      brokenConfirmedPaths: paths.filter(p => p.tier === 'CONFIRMED').length,
      brokenPotentialPaths: paths.filter(p => p.tier === 'POTENTIAL').length,
      relatedFindingIds: findingIds, justificationRef: '경로 시작 주체의 능력 간선 집합 통제',
      remediationFindingId: (paths.find(p => p.tier === 'CONFIRMED') || paths[0]).findingIds[0] || null };
  }).sort((a, b) => b.brokenConfirmedPaths - a.brokenConfirmedPaths
    || b.brokenPotentialPaths - a.brokenPotentialPaths || compare(a.nodeId, b.nodeId));
}
