import { useMutation, useQuery } from '@tanstack/react-query';
import { exportIsmsPReport, fetchIsmsPReport } from './ismsp-source';
import type { IsmsPExportOptions } from './types';

/** ISMS-P 보고서 조회 — 결정론 결과이므로 stale 처리 없이 캐시 유지. */
export function useIsmsPReport(analysisId: string) {
  return useQuery({
    queryKey: ['ismsp-report', analysisId],
    queryFn: () => fetchIsmsPReport(analysisId),
    enabled: !!analysisId,
    staleTime: Infinity,
  });
}

/** 내보내기 — 형식별 처리는 exportIsmsPReport(ismsp-source.ts)에 위임한다. */
export function useIsmsPExport(analysisId: string) {
  return useMutation({
    mutationFn: (options: IsmsPExportOptions) => exportIsmsPReport(analysisId, options),
  });
}
