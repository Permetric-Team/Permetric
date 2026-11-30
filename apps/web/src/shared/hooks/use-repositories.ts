import { useQuery } from '@tanstack/react-query';
import { apiClient } from '../api/client';

export interface Repository {
  id: string;
  fullName: string;
  defaultBranch: string;
  updatedAt: string;
  isAnalyzable: 'true' | 'false' | 'unknown';
  analyzabilityCheckedAt: string | null;
  lastAnalysis: { status: string; analyzedAt: string | null };
}

export interface RepositoryList {
  items: Repository[];
  nextCursor: string | null;
  installState: 'installed' | 'none' | 'selected_partial';
}

export interface Branch {
  name: string;
  isDefault?: boolean;
}

export function useRepositories(params: { sort?: string; q?: string }) {
  const qs = new URLSearchParams();
  if (params.sort) qs.set('sort', params.sort);
  if (params.q) qs.set('q', params.q);
  const query = qs.toString();
  return useQuery({
    queryKey: ['repositories', params.sort ?? '', params.q ?? ''],
    queryFn: () =>
      apiClient<RepositoryList>(
        `/v1/repositories${query ? `?${query}` : ''}`,
      ),
    // **이 화면에 들어올 때마다 다시 가져온다.**
    //
    // 목록에는 "분석함 / 미분석" 배지가 있고, 그 값은 사용자가 이 화면을
    // 떠나 있는 동안 바뀐다(분석을 하고 돌아오니까). 전역 `staleTime` 이
    // 30초라 캐시가 그대로 나갔고, 그래서 방금 분석한 레포가 여전히
    // "미분석" 으로 보였다 — 새로고침(F5)을 눌러야만 맞았다.
    refetchOnMount: 'always',
  });
}

export function useBranches(repoId: string | null) {
  return useQuery({
    queryKey: ['branches', repoId],
    enabled: !!repoId,
    queryFn: () =>
      apiClient<{ items: Branch[] }>(`/v1/repositories/${repoId}/branches`),
  });
}

export interface IacRoot {
  path: string;
  fileCount: number;
  hasBackend: boolean;
}

export interface IacRootsResponse {
  roots: IacRoot[];
  unsupportedDetected: string[];
  single: boolean;
}

export function useIacRoots(repoId: string | null, branch: string | null) {
  return useQuery({
    queryKey: ['iac-roots', repoId, branch],
    enabled: !!repoId && !!branch,
    queryFn: () =>
      apiClient<IacRootsResponse>(`/v1/repositories/${repoId}/iac-roots`),
  });
}
