import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiClient } from '../api/client';

export type TriageStatus = 'none' | 'reviewed' | 'snoozed' | 'dismissed';

/** PATCH triage — 개인 상태만(3.4). 성공 시 findings 목록 갱신. */
export function useTriageMutation(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ fid, triage }: { fid: string; triage: TriageStatus }) =>
      apiClient<{ findingId: string; triage: TriageStatus; updatedAt: string }>(
        `/v1/analyses/${id}/findings/${fid}/triage`,
        { method: 'PATCH', body: JSON.stringify({ triage }) },
      ),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['findings', id] }),
  });
}

export interface FindingRow {
  findingId: string;
  file: string; // 실제 소스 파일 경로(.tf), 미상 시 주체 주소
  lineNo: number | null;
  principal: string;
  riskType: string;
  riskLevel: string;
  tier: string;
  summary: string;
  techniqueId: string;
  hasRemediation: boolean;
  triage: string;
}

export interface TraceStep {
  check: string;
  passed: boolean;
  detail: string;
}

export interface EvidenceDetail {
  findingId: string;
  techniqueId: string;
  tier: string;
  kbVersion: string;
  sources: Array<{ type: string; ref: string; excerpt: string; relevance: number }>;
  explanationKo: string | null;
  remediation: { mitigation: string | null; suggestedFix: string | null };
  decisionTrace: TraceStep[];
  reasonPotential: string;
  chokepoint: boolean;
  title: string;
  severity: string;
  principal: string;
  actions: string[];
  resources: string[];
  sourceFile: string | null;
  sourceLine: number | null;
  sourceSnippet: Array<{ line: number; text: string }>;
  verification: {
    status: 'VERIFIED' | 'DISAGREEMENT' | 'UNVERIFIED';
    method: 'SMT' | 'CROSS_CHECK' | 'NONE';
    detail: string;
  } | null;
}

export interface GraphData {
  nodes: Array<{ id: string; kind: string; label: string }>;
  edges: Array<{
    id: string;
    from: string;
    to: string;
    capability: string;
    justification: { summary: string };
  }>;
  paths: Array<{
    pathId: string;
    techniqueId?: string;
    findingIds?: string[];
    edgeIds?: string[];
    tier: string;
    chokePoint: string | null;
    sequence: string[];
    verification: 'verified' | 'unverified';
    chokePointLeverage: number | null;
    blastRadius: { theoretical: string[]; actuallyUsed: string[] | null };
  }>;
  provenance: Record<string, string>;
  integrityHash: string;
}

/** 신선도를 확인하지 못한 이유. `OK` 가 아니면 `isStale` 은 **모름**이다. */
export type StalenessReason =
  | 'OK'
  | 'NOT_COMPLETED'
  | 'NO_COMMIT'
  | 'NO_INSTALLATION'
  | 'LOOKUP_FAILED';

export interface Staleness {
  analyzedCommit: string;
  repoCurrentCommit: string | null;
  isStale: boolean;
  commitsBehind: number | null;
  /** 레포 현재 상태를 실제로 확인했는가. `false` 면 `isStale` 을 믿으면 안 된다. */
  checked: boolean;
  reason: StalenessReason;
}

/** "확인하지 못했다" 를 사용자 말로. */
export function stalenessUnknownKo(reason: StalenessReason): string {
  switch (reason) {
    case 'NO_INSTALLATION':
      return 'GitHub 연결이 없어 레포 변경 여부를 확인하지 못했습니다.';
    case 'LOOKUP_FAILED':
      return 'GitHub 조회에 실패해 레포 변경 여부를 확인하지 못했습니다.';
    case 'NO_COMMIT':
      return '분석 시점 커밋이 기록되지 않아 레포 변경 여부를 확인하지 못했습니다.';
    case 'NOT_COMPLETED':
      return '분석이 아직 끝나지 않아 레포 변경 여부를 확인하지 못했습니다.';
    default:
      return '레포 변경 여부를 확인하지 못했습니다.';
  }
}
export interface AnalysisDetail {
  id: string;
  repository: string;
  branch: string;
  commitSha: string;
  mode: string;
  status: string;
  progress: number;
  summary: Record<string, unknown>;
  staleness: Staleness;
}

/** 분석 상세 — 신선도 배너(7.1.1)용. 완료 화면에서 60초 간격 폴링. */
export function useAnalysisDetail(id: string) {
  return useQuery({
    queryKey: ['analysis-detail', id],
    queryFn: () => apiClient<AnalysisDetail>(`/v1/analyses/${id}`),
    refetchInterval: 60_000,
  });
}

export function useFindings(id: string, tier?: string) {
  return useQuery({
    queryKey: ['findings', id, tier ?? ''],
    queryFn: () =>
      apiClient<{ items: FindingRow[]; nextCursor: string | null }>(
        `/v1/analyses/${id}/findings${tier ? `?tier=${tier}` : ''}`,
      ),
  });
}

export function useEvidence(id: string, fid: string | null) {
  return useQuery({
    queryKey: ['evidence', id, fid],
    enabled: !!fid,
    queryFn: () =>
      apiClient<EvidenceDetail>(`/v1/analyses/${id}/findings/${fid}/evidence`),
  });
}

export function useGraph(id: string) {
  return useQuery({
    queryKey: ['graph', id],
    queryFn: () => apiClient<GraphData>(`/v1/analyses/${id}/graph`),
  });
}


export interface RiskFinding {
  rule: string;
  tier: string;
  severity: string;
}
export interface UnusedPermission {
  principal: string;
  service: string;
  action: string | null;
  resource: string;
  state: 'USED' | 'UNUSED';
  usageCount: number | null;
  lastUsed: string | null;
  grade: string;
  signalType: 'FREQUENCY' | 'RECENCY' | 'PRESENCE';
  source: 'CLOUDTRAIL' | 'ACCESS_ADVISOR' | 'ACCESS_ANALYZER';
  matchConfidence: 'EXACT' | 'NAME' | 'NONE';
  removalPriority: 'CRITICAL_REMOVE' | 'SCOPE_DOWN' | 'REVIEW' | 'KEEP';
  riskFinding: RiskFinding | null;
  usageMatched: boolean;
  description: string;
}
export interface UsageManifest {
  source: string;
  signalType: string;
  asOf: string | null;
  window: { days: number | null } | null;
  gradeVer: string;
  matched: string[];
  unmatched: string[];
}

export interface ManifestFileRead {
  path: string;
  type: string; // tf | tfvars | lock
  bytes: number;
}
export interface ManifestFileSkipped {
  path: string;
  reason: string; // STATE_EXCLUDED | PROVIDER_CACHE | NON_IAC | SYMLINK
}
export interface ManifestSecretFlag {
  path: string;
  line: number;
  kind: string;
  value: string; // 마스킹됨
}
export interface IngestionManifest {
  detectedRoots: string[];
  analyzedRoot: string;
  filesRead: ManifestFileRead[];
  filesSkipped: ManifestFileSkipped[];
  unresolvedRefs: number;
  secretsFlagged: ManifestSecretFlag[];
  unsupportedDetected: string[];
}

export function useManifest(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ['manifest', id],
    enabled,
    queryFn: () => apiClient<IngestionManifest>(`/v1/analyses/${id}/manifest`),
  });
}

export function useUnusedPermissions(id: string) {
  return useQuery({
    queryKey: ['unused', id],
    retry: false, // 423 CAPABILITY_LOCKED은 재시도하지 않음
    queryFn: () =>
      apiClient<{ items: UnusedPermission[]; manifest: UsageManifest | null }>(
        `/v1/analyses/${id}/unused-permissions`,
      ),
  });
}
