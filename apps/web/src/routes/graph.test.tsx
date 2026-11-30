import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GraphPage } from './graph';

const mocks = vi.hoisted(() => ({ graph: vi.fn(), findings: vi.fn(), evidence: vi.fn() }));
vi.mock('../shared/hooks/use-analysis-results', () => ({ useGraph: mocks.graph, useFindings: mocks.findings, useEvidence: mocks.evidence }));

const graph = {
  nodes: [
    { id: 'role.a', kind: 'principal', label: 'Role A' },
    { id: 'role.b', kind: 'principal', label: 'Role B' },
    { id: 'service', kind: 'service', label: 'iam' },
  ],
  edges: [{ id: 'edge-a', from: 'role.a', to: 'role.b', capability: 'CAN_ASSUME', justification: { summary: 'Trust policy' } }],
  paths: [{ pathId: 'path-a', tier: 'CONFIRMED', chokePoint: 'role.b', sequence: ['role.a', 'role.b'], verification: 'unverified', chokePointLeverage: 1 }],
};
const fit = vi.fn();
const zoom = vi.fn((): unknown => 1);
const collection = { removeClass: vi.fn(), addClass: vi.fn() };
const cy = { on: vi.fn(), ready: vi.fn(), fit, zoom, center: vi.fn(), destroy: vi.fn(), resize: vi.fn(), width: () => 1000, height: () => 720, elements: () => collection, getElementById: () => ({ length: 0 }) };
const cytoscape = vi.fn((_options: unknown) => cy);

function mount() {
  return render(<MemoryRouter initialEntries={['/analysis/a/graph']}><Routes><Route path="/analysis/:id/graph" element={<GraphPage />} /></Routes></MemoryRouter>);
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.graph.mockReturnValue({ data: graph, isLoading: false, isError: false });
  mocks.findings.mockReturnValue({ data: { items: [{ principal: 'role.a', riskLevel: 'critical', tier: 'CONFIRMED', findingId: 'f-a' }] }, isLoading: false });
  mocks.evidence.mockReturnValue({ data: null, isLoading: false });
  Object.assign(window, { cytoscape });
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
});
afterEach(() => { vi.unstubAllGlobals(); delete (window as unknown as { cytoscape?: unknown }).cytoscape; });

describe('permission graph presentation', () => {
  it('keeps the graph API nodes and relations intact', async () => {
    mount();
    await waitFor(() => expect(cytoscape).toHaveBeenCalled());
    const options = cytoscape.mock.calls[0][0] as unknown as { elements: Array<{ data: Record<string, unknown> }> };
    expect(options.elements.map(e => e.data.id)).toEqual(['role.a', 'role.b', 'service', 'edge-a']);
    expect(options.elements[3].data).toMatchObject({ source: 'role.a', target: 'role.b', kind: 'CAN_ASSUME', just: 'Trust policy' });
  });
  it('marks actual path choke points separately from risky principals', async () => {
    mount();
    await waitFor(() => expect(cytoscape).toHaveBeenCalled());
    const options = cytoscape.mock.calls[0][0] as unknown as { elements: Array<{ data: Record<string, unknown> }> };
    expect(options.elements[0].data.choke).toBe(0);
    expect(options.elements[1].data.choke).toBe(1);
    // Risk and choke-point status must not replace the node-type color or white fill.
    expect(options.elements[0].data.color).toBe(options.elements[1].data.color);
    expect(options.elements.slice(0, 3).every(e => e.data.fill === '#ffffff')).toBe(true);
  });
  it('supports zoom and fitting the original graph', async () => {
    mount();
    await waitFor(() => expect(cytoscape).toHaveBeenCalled());
    fireEvent.click(screen.getByRole('button', { name: '그래프 확대' }));
    expect(zoom).toHaveBeenLastCalledWith({ level: 1.2, renderedPosition: { x: 500, y: 360 } });
    fireEvent.click(screen.getByRole('button', { name: '그래프 전체 보기' }));
    expect(fit).toHaveBeenCalledWith(undefined, 48);
  });
  it('opens the finding belonging to the selected path, not another risk on the same principal', async () => {
    mocks.graph.mockReturnValue({ data: { ...graph, paths: [{ ...graph.paths[0],
      chokePoint: 'role.a', findingIds: ['path-policy'], edgeIds: ['edge-a'] }] }, isLoading: false, isError: false });
    mocks.findings.mockReturnValue({ data: { items: [
      { principal: 'role.a', riskLevel: 'critical', tier: 'CONFIRMED', findingId: 'unrelated-credential' },
      { principal: 'role.a', riskLevel: 'high', tier: 'CONFIRMED', findingId: 'path-policy' },
    ] } });
    mount();
    await waitFor(() => expect(cytoscape).toHaveBeenCalled());
    fireEvent.click(screen.getByRole('button', { name: /공격 경로 목록/ }));
    fireEvent.click(screen.getByRole('button', { name: /Role A → Role B/ }));
    await waitFor(() => expect(mocks.evidence).toHaveBeenLastCalledWith('a', 'path-policy'));
  });
  it('reports a renderer failure and lets the user retry', async () => {
    cytoscape.mockImplementationOnce(() => { throw new Error('renderer unavailable'); });
    mount();
    expect((await screen.findByRole('alert')).textContent).toContain('그래프를 표시하지 못했습니다');
    fireEvent.click(screen.getByRole('button', { name: '다시 시도' }));
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
  });
});
