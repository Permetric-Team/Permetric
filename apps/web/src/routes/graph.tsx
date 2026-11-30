import { useEffect, useRef, useState } from 'react';
import { useParams } from 'react-router-dom';
import { useGraph, useFindings, useEvidence } from '../shared/hooks/use-analysis-results';
import { TierBadge, SeverityBadge, DecisionTrace } from '../shared/ui/result-ui';
import { NativeIcon } from '../shared/ui/native-icon';

/* Restrained semantic colors shared with the native app surfaces. */
const INK = '#26354b';
const PAPER = '#ffffff';
const EDGE_COLORS = {
  escalation: '#f0a295', assume: '#97c3ff', other: '#cad4e3',
};
const KINDCOL: Record<string, string> = {
  principal: '#3e75bf', resource: '#287f74', service: '#8164b6',
};
// 공식 AWS Architecture Icons(public/aws/*.svg)가 준비된 서비스.
const SVC_ICONS = new Set([
  'iam', 'sts', 'kms', 'secretsmanager', 's3', 'lambda', 'ec2', 'ecs',
  'dynamodb', 'ssm', 'cloudformation', 'cloudtrail', 'glue',
]);
const SEVRANK: Record<string, number> = { critical: 3, high: 2, medium: 1, low: 0 };

let bundlePromise: Promise<void> | null = null;
function loadCy(): Promise<void> {
  if ((window as unknown as { cytoscape?: unknown }).cytoscape) return Promise.resolve();
  if (bundlePromise) return bundlePromise;
  bundlePromise = new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = '/cytoscape-bundle.js';
    s.onload = () => resolve();
    s.onerror = () => reject(new Error('cytoscape bundle load failed'));
    document.body.appendChild(s);
  });
  return bundlePromise;
}

/** Readable node cards and curved relations; all elements come from the graph API. */
const STYLE = [
  { selector: 'node', style: {
    label: 'data(label)', 'font-family': 'Pretendard, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif',
    'font-size': 16, 'font-weight': 700, color: INK,
    'text-valign': 'center', 'text-halign': 'center', 'text-wrap': 'ellipsis', 'text-max-width': 164,
    'background-color': PAPER, 'border-width': 2.2, 'border-color': 'data(color)',
    shape: 'round-rectangle', width: 192, height: 64,
    'overlay-opacity': 0, 'text-outline-width': 0,
  } },
  { selector: 'node[kind="resource"]', style: { width: 160, height: 56, 'text-max-width': 136 } },
  { selector: 'node[kind="service"]', style: { width: 176, height: 56, 'text-max-width': 144 } },
  { selector: 'node[icon]', style: {
    'background-image': 'data(icon)', 'background-fit': 'none',
    'background-width': 20, 'background-height': 20,
    'background-position-x': 12, 'background-position-y': '50%',
    'text-margin-x': 14, 'text-max-width': 132,
  } },
  { selector: 'node[choke=1]', style: { 'border-width': 4.5 } },
  { selector: 'edge', style: {
    width: 1.8, 'line-color': EDGE_COLORS.other, 'target-arrow-color': EDGE_COLORS.other,
    'target-arrow-shape': 'triangle', 'curve-style': 'bezier',
    'arrow-scale': .9, opacity: .85, 'overlay-opacity': 0,
  } },
  { selector: 'edge[kind="ESCALATES_TO"]', style: { 'line-color': EDGE_COLORS.escalation, 'target-arrow-color': EDGE_COLORS.escalation, width: 2.2, opacity: 1 } },
  { selector: 'edge[kind="CAN_ASSUME"]', style: { 'line-color': EDGE_COLORS.assume, 'target-arrow-color': EDGE_COLORS.assume, 'line-style': 'dashed', 'line-dash-pattern': [6, 4], width: 2 } },
  { selector: 'edge[dashed=1]', style: { 'line-style': 'dashed', 'line-dash-pattern': [4, 4], opacity: .85 } },
  { selector: 'node.focus', style: { 'z-index': 10 } },
  { selector: 'edge.focus', style: { width: 3.5, opacity: 1 } },
  { selector: '.dim', style: { opacity: .15 } },
];

export function GraphPage() {
  const { id } = useParams<{ id: string }>();
  const graph = useGraph(id!);
  const findings = useFindings(id!);
  const containerRef = useRef<HTMLDivElement>(null);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const cyRef = useRef<any>(null);
  const [selPrincipal, setSelPrincipal] = useState<string | null>(null);
  const [pathFindingId, setPathFindingId] = useState<string | null>(null);
  const [selEdge, setSelEdge] = useState<{
    id: string;
    from: string;
    to: string;
    capability: string;
    justification: string;
  } | null>(null);
  const [pathsOpen, setPathsOpen] = useState(false);
  const [renderError, setRenderError] = useState(false);
  const [graphRetry, setGraphRetry] = useState(0);

  function zoomGraph(factor: number) {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({ level: Math.min(2.5, Math.max(.2, cy.zoom() * factor)), renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
  }

  // 초크포인트 랭킹 — 경로를 가장 많이 통제하는(레버리지) 차단 지점 순.
  const chokeRank = (() => {
    const counts: Record<string, { paths: number; confirmed: number }> = {};
    (graph.data?.paths ?? []).forEach((p) => {
      if (!p.chokePoint) return;
      const c = counts[p.chokePoint] ?? { paths: 0, confirmed: 0 };
      c.paths += 1;
      if (p.tier === 'CONFIRMED') c.confirmed += 1;
      counts[p.chokePoint] = c;
    });
    return Object.entries(counts)
      .map(([principal, c]) => ({ principal, ...c }))
      .sort((a, b) => b.confirmed - a.confirmed || b.paths - a.paths
        || (a.principal < b.principal ? -1 : a.principal > b.principal ? 1 : 0));
  })();

  const worst: Record<string, { sev: string; tier: string; findingId: string }> = {};
  (findings.data?.items ?? []).forEach((f) => {
    const cur = worst[f.principal];
    if (!cur || (SEVRANK[f.riskLevel] ?? 0) > (SEVRANK[cur.sev] ?? 0)) {
      worst[f.principal] = { sev: f.riskLevel, tier: f.tier, findingId: f.findingId };
    }
  });
  const selFinding = pathFindingId ?? (selPrincipal ? (worst[selPrincipal]?.findingId ?? null) : null);
  const evidence = useEvidence(id!, selFinding);

  useEffect(() => {
    if (!graph.data || !containerRef.current) return;
    let cancelled = false;
    setRenderError(false);
    const resizeObserver = new ResizeObserver(() => cyRef.current?.resize());
    resizeObserver.observe(containerRef.current);
    loadCy().then(() => {
      if (cancelled || !containerRef.current) return;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const cytoscape = (window as any).cytoscape;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const els: any[] = [];
      const chokePoints = new Set(graph.data!.paths.map(p => p.chokePoint).filter(Boolean));
      graph.data!.nodes.forEach((n) => {
        const color = KINDCOL[n.kind] ?? KINDCOL.resource;
        const svc = (n.label || '').toLowerCase();
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const data: any = { id: n.id, label: n.label, kind: n.kind, color, fill: PAPER, choke: chokePoints.has(n.id) ? 1 : 0 };
        if (n.kind === 'service' && SVC_ICONS.has(svc)) data.icon = `/aws/${svc}.svg`;
        els.push({ data });
      });
      const ids = new Set(graph.data!.nodes.map((n) => n.id));
      graph.data!.edges.forEach((e) => {
        if (!ids.has(e.from) || !ids.has(e.to)) return;
        els.push({
          data: {
            id: e.id,
            source: e.from,
            target: e.to,
            kind: e.capability,
            just: e.justification.summary,
            dashed: e.justification.summary.includes('POTENTIAL') ? 1 : 0,
          },
        });
      });
      if (cyRef.current) cyRef.current.destroy();
      cyRef.current = cytoscape({
        container: containerRef.current,
        elements: els,
        style: STYLE,
        layout: { name: 'dagre', rankDir: 'LR', nodeSep: 20, rankSep: 104, padding: 48 },
        minZoom: 0.2,
        maxZoom: 2.5,
        wheelSensitivity: 0.2,
      });
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      cyRef.current.on('tap', 'node', (evt: any) => {
        setPathFindingId(null);
        setSelEdge(null);
        setSelPrincipal(evt.target.id());
      });
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      cyRef.current.on('tap', 'edge', (evt: any) => {
        setPathFindingId(null);
        const d = evt.target.data();
        setSelPrincipal(null);
        setSelEdge({
          id: d.id,
          from: d.source,
          to: d.target,
          capability: d.kind,
          justification: d.just ?? '',
        });
      });
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      cyRef.current.on('tap', (evt: any) => {
        if (evt.target === cyRef.current) {
          setPathFindingId(null);
          setSelPrincipal(null);
          setSelEdge(null);
        }
      });
      cyRef.current.ready(() => {
        cyRef.current.fit(undefined, 40);
        if (cyRef.current.zoom() > 1.6) {
          cyRef.current.zoom(1.6);
          cyRef.current.center();
        }
      });
    }).catch(() => {
      bundlePromise = null;
      if (!cancelled) setRenderError(true);
    });
    return () => {
      cancelled = true;
      resizeObserver.disconnect();
      if (cyRef.current) {
        cyRef.current.destroy();
        cyRef.current = null;
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph.data, findings.data, graphRetry]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.elements().removeClass('focus dim');
    if (selPrincipal) {
      const node = cy.getElementById(selPrincipal);
      if (node && node.length) {
        cy.elements().addClass('dim');
        node.closedNeighborhood().removeClass('dim');
        node.addClass('focus');
      }
    } else if (selEdge) {
      const edge = cy.getElementById(selEdge.id);
      if (edge && edge.length) {
        cy.elements().addClass('dim');
        edge.removeClass('dim').addClass('focus');
        edge.connectedNodes().removeClass('dim');
      }
    }
  }, [selPrincipal, selEdge]);

  const pathCount = graph.data?.paths?.length ?? 0;

  return (
    <div className="pm-graph-page">
      <div>
        {/* 도면 캡션 */}
        <div className="flex items-center justify-between gap-3 mb-2">
          <span className="pm-section-title">권한 관계와 상승 경로</span>
          <span className="bp-fig tabular-nums">
            경로 {pathCount}개 · 차단 지점 {chokeRank.length}개
          </span>
        </div>

        {graph.isError && (
          <div className="mb-2 px-3 py-2 text-xs bg-red-50 border border-red-300 rounded-sm text-red-700">
            그래프를 불러오지 못했습니다. 잠시 후 다시 시도하세요.
          </div>
        )}
        {!graph.isError && graph.data && graph.data.nodes.length === 0 && (
          <div className="mb-2 px-3 py-2 text-xs bg-emerald-50 border border-emerald-300 rounded-sm text-emerald-800">
            그래프에 표시할 위험 관계가 없습니다 — 최소권한 상태입니다.
          </div>
        )}

        {/* 도면지 — 모눈 위에 그린다 */}
        <div className="pm-graph-canvas-shell">
          <div className="pm-graph-toolbar">
            <div className="pm-graph-kind-key">
              <div className="pm-graph-kinds" aria-label="노드 유형 범례">
                <span style={{ color: KINDCOL.principal }}><i aria-hidden="true" />주체 · 역할</span>
                <span style={{ color: KINDCOL.resource }}><i aria-hidden="true" />리소스</span>
                <span style={{ color: KINDCOL.service }}><i aria-hidden="true" />AWS 서비스</span>
              </div>
              <p className="pm-graph-encoding">테두리 색 = 노드 유형 · 내부는 흰색 · 굵은 테두리 = 차단 지점</p>
              <div className="pm-graph-edge-key" aria-label="연결선 색상 범례">
                <span><i style={{ color: EDGE_COLORS.escalation }} aria-hidden="true">→</i>권한 상승</span>
                <span><i style={{ color: EDGE_COLORS.assume }} aria-hidden="true">→</i>역할 전환 (AssumeRole)</span>
                <span><i style={{ color: EDGE_COLORS.other }} aria-hidden="true">→</i>기타 권한 관계</span>
              </div>
              <div className="pm-graph-line-key" aria-label="연결선 모양 범례">
                <span><i aria-hidden="true" />실선: 일반 권한 관계·권한 상승</span>
                <span><i className="is-dashed" aria-hidden="true" />점선: 역할 전환 또는 검토(POTENTIAL)</span>
              </div>
            </div>
            <div className="pm-graph-controls" role="group" aria-label="그래프 확대 및 축소">
              <button type="button" onClick={() => zoomGraph(1 / 1.2)} aria-label="그래프 축소" title="축소"><NativeIcon name="minus" /></button>
              <button type="button" onClick={() => zoomGraph(1.2)} aria-label="그래프 확대" title="확대"><NativeIcon name="plus" /></button>
              <button type="button" onClick={() => cyRef.current?.fit(undefined, 48)} aria-label="그래프 전체 보기" title="전체 보기"><NativeIcon name="fit" /></button>
            </div>
          </div>
          <div
            ref={containerRef}
            className="pm-graph-canvas w-full"
            role="img"
            aria-label={`권한 관계 그래프: 노드 ${graph.data?.nodes.length ?? 0}개, 경로 ${pathCount}개. 노드와 연결선을 선택해 근거를 확인할 수 있습니다.`}
          />
          {(graph.isLoading || findings.isLoading) && <div className="pm-graph-state" role="status">권한 관계를 불러오는 중…</div>}
          {renderError && <div className="pm-graph-state" role="alert"><p>그래프를 표시하지 못했습니다.</p><button type="button" className="bp-btn bp-btn-outline px-4" onClick={() => setGraphRetry(v => v + 1)}>다시 시도</button></div>}
          <p className="pm-graph-canvas-hint">드래그로 이동 · 스크롤로 확대 · 노드와 연결선을 선택해 근거 확인</p>
        </div>


      </div>

      <div className="pm-graph-inspector space-y-3">
        {chokeRank.length > 0 && (
          <div className="bp-sheet p-4">
            <div className="bp-label mb-2.5">우선 차단 지점</div>
            <ol className="border-t border-slate-100">
              {chokeRank.map((c, i) => (
                <li key={c.principal}>
                  <button
                    onClick={() => {
                      setSelEdge(null);
                      setSelPrincipal(c.principal);
                      setPathFindingId(null);
                    }}
                    className={`w-full flex items-center gap-2.5 text-left px-2 py-2 border-b border-l-[3px] border-slate-100 text-sm transition-colors ${
                      selPrincipal === c.principal
                        ? 'border-l-pink-500 bg-pink-50 text-pink-800'
                        : 'border-l-transparent hover:bg-slate-50 text-slate-700'
                    }`}
                  >
                    <span className="font-mono text-[11px] font-bold text-pink-600 w-5 shrink-0 tabular-nums">
                      {String(i + 1).padStart(2, '0')}
                    </span>
                    <span className="truncate flex-1 font-mono text-xs">
                      {c.principal.split('.').pop()}
                    </span>
                    <span
                      className="bp-fig shrink-0 tabular-nums"
                      title="이 지점을 지나는 경로 수(레버리지)"
                    >
                      경로 {c.paths}
                      {c.confirmed > 0 && (
                        <span className="text-emerald-700"> · 확정 {c.confirmed}</span>
                      )}
                    </span>
                  </button>
                </li>
              ))}
            </ol>
            <p className="text-[11px] text-slate-500 mt-2.5 leading-relaxed">
              한 지점을 차단하면 그 경로 전부가 끊깁니다 — 우선 조치 순서.
            </p>
          </div>
        )}

        {pathCount > 0 && (
          <div className="bp-sheet p-4">
            <button
              onClick={() => setPathsOpen((v) => !v)}
              aria-expanded={pathsOpen}
              className="w-full flex items-center justify-between bp-label hover:text-slate-700 transition-colors"
            >
              <span>공격 경로 목록 ({pathCount})</span>
              <NativeIcon name="right" className={pathsOpen ? 'rotate-90' : ''} />
            </button>
            {pathsOpen && (
              <ul className="mt-2.5 border-t border-slate-100">
                {graph.data!.paths.map((p) => (
                  <li key={p.pathId}>
                    <button
                      onClick={() => {
                        if (p.chokePoint) {
                          setSelEdge(null);
                          setPathFindingId(p.findingIds?.[0] ?? null);
                          setSelPrincipal(p.chokePoint);
                        }
                      }}
                      className="w-full text-left px-2 py-2 border-b border-slate-100 hover:bg-slate-50 transition-colors"
                    >
                      <span className="flex items-center gap-1.5 flex-wrap mb-1">
                        <span
                          className={`bp-tag border ${
                            p.tier === 'CONFIRMED'
                              ? 'bg-emerald-50 text-emerald-800 border-emerald-300'
                              : 'bg-amber-50 text-amber-800 border-dashed border-amber-400'
                          }`}
                        >
                          {p.tier === 'CONFIRMED' ? '확정' : '검토'}
                        </span>
                        {p.verification === 'verified' && (
                          <span
                            title="판정 엔진과 분리된 경로(SMT/교차검증)로 재확인됨 — D-24"
                            className="bp-tag bg-violet-50 text-violet-700 border border-violet-300"
                          >
                            독립검증
                          </span>
                        )}
                        {p.chokePointLeverage != null && p.chokePointLeverage > 1 && (
                          <span
                            className="bp-fig text-pink-600"
                            title="이 초크포인트가 통제하는 경로 수(레버리지)"
                          >
                            ×{p.chokePointLeverage}
                          </span>
                        )}
                      </span>
                      <span className="block font-mono text-[11px] text-slate-600 leading-relaxed">
                        {p.sequence.map((s) => graph.data!.nodes.find(n => n.id === s)?.label ?? s).join(' → ')}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}

        {selEdge && (
          <div className="bp-sheet border-slate-900 p-4 space-y-2.5 animate-draw-in">
            <div className="bp-label">엣지 · capability</div>
            <div className="flex items-center gap-2 text-sm">
              <span className="font-mono text-xs text-slate-800">
                {selEdge.from.split('.').pop()}
              </span>
              <span className="font-mono text-slate-400">──▶</span>
              <span className="font-mono text-xs text-slate-800">
                {selEdge.to.split('.').pop()}
              </span>
            </div>
            <span className="bp-tag border border-slate-300 bg-slate-50 text-slate-700 font-mono">
              {selEdge.capability}
            </span>
            {selEdge.justification && (
              <p className="text-sm text-slate-600 leading-relaxed border-t border-slate-100 pt-2.5">
                {selEdge.justification}
              </p>
            )}
          </div>
        )}

        {!selPrincipal && !selEdge && (
          <div className="border border-dashed border-slate-300 bg-white p-4 text-sm text-slate-500 leading-relaxed rounded-sm">
            노드를 클릭하면 판정 근거(decisionTrace), 엣지를 클릭하면 그 권한 관계의 근거가
            표시됩니다.
          </div>
        )}
        {selPrincipal && evidence.data && (
          <div className="bp-sheet p-4 space-y-3 animate-draw-in">
            <div className="flex items-center gap-1.5 flex-wrap">
              <TierBadge tier={evidence.data.tier} />
              <SeverityBadge level={evidence.data.severity} />
            </div>
            <div className="text-sm font-bold text-slate-900 leading-snug">
              {evidence.data.title}
            </div>
            <div className="font-mono text-[11px] text-slate-400">{evidence.data.principal}</div>
            <div className="border-t border-slate-100 pt-3">
              <div className="bp-label mb-2">decisionTrace</div>
              <DecisionTrace steps={evidence.data.decisionTrace} />
            </div>
          </div>
        )}
        {selPrincipal && !evidence.data && !evidence.isLoading && (
          <div className="border border-emerald-200 bg-emerald-50 p-4 text-sm text-emerald-800 rounded-sm">
            이 노드에는 연결된 위협 판정이 없습니다(안전).
          </div>
        )}
      </div>
    </div>
  );
}

