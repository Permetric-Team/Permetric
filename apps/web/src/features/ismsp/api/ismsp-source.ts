/**
 * ISMS-P 데이터 접근 계층 — 화면은 이 파일만 바라본다.
 *
 * 현재는 샘플 JSON(목데이터)을 반환하고, 실제 API가 준비되면
 * USE_MOCK 을 false 로 바꾸는 것만으로 교체된다. 화면 코드는 수정 불필요.
 *
 * 실제 엔드포인트: GET /v1/analyses/{id}/reports/isms-p  (openapi.yaml)
 */
import { apiClient } from '../../../shared/api/client';
import { buildExportFilename } from '../export/filename';
import { triggerBlobDownload } from '../export/download';
import { buildControlRowsCsvBlob } from '../export/csv';
import { buildReportJsonBlob } from '../export/json';
import { buildControlRows } from '../export/flatten';
import sampleReport from './sample-report.json';
import type { IsmsPExportOptions, IsmsPReport } from './types';

/** API 연결 시 false 로 변경. */
const USE_MOCK = false;

/** 목데이터의 metadata는 '<injected>' placeholder이므로 화면용으로 보정한다. */
function normalizeMock(raw: IsmsPReport): IsmsPReport {
  const isPlaceholder = (v: string) => !v || v.startsWith('<');
  return {
    ...raw,
    metadata: {
      analyzedAt: isPlaceholder(raw.metadata.analyzedAt)
        ? '2026-07-23T07:16:55Z'
        : raw.metadata.analyzedAt,
      targetRepo: raw.metadata.targetRepo,
      commitHash: isPlaceholder(raw.metadata.commitHash)
        ? 'a1b2c3d4e5f6a7b8c9d0'
        : raw.metadata.commitHash,
    },
  };
}

/** ISMS-P 보고서 조회. */
export async function fetchIsmsPReport(analysisId: string): Promise<IsmsPReport> {
  if (USE_MOCK) {
    return normalizeMock(sampleReport as unknown as IsmsPReport);
  }
  return apiClient<IsmsPReport>(`/v1/analyses/${analysisId}/reports/isms-p`);
}

/**
 * 보고서 내보내기 — 형식별로 즉시 파일 다운로드까지 처리한다(중간 화면 없음).
 *
 * PDF_DOWNLOAD는 pdf-builder.ts로 곧장 Blob을 만들어 다른 형식과 동일하게
 * 여기서 처리한다. XLSX/DOCX/PDF_DOWNLOAD는 각각 동적 import로 지연 로딩한다.
 *
 * 서버 export 엔드포인트는 없다(export 자체가 클라이언트 전용). 필요한 report는
 * useIsmsPExport 훅 시그니처를 그대로 유지하기 위해 여기서 다시 조회한다.
 */
export async function exportIsmsPReport(
  analysisId: string,
  options: IsmsPExportOptions,
): Promise<void> {
  const report = await fetchIsmsPReport(analysisId);
  const targetRepo = report.metadata.targetRepo;

  switch (options.format) {
    case 'CSV': {
      const rows = buildControlRows(report.controls);
      triggerBlobDownload(buildControlRowsCsvBlob(rows), buildExportFilename(targetRepo, 'csv'));
      return;
    }
    case 'JSON': {
      triggerBlobDownload(buildReportJsonBlob(report), buildExportFilename(targetRepo, 'json'));
      return;
    }
    case 'XLSX': {
      const { buildXlsxBlob } = await import('../export/xlsx-builder');
      const blob = await buildXlsxBlob(report.controls);
      triggerBlobDownload(blob, buildExportFilename(targetRepo, 'xlsx'));
      return;
    }
    case 'DOCX': {
      const { buildDocxBlob } = await import('../export/docx-builder');
      const blob = await buildDocxBlob(report);
      triggerBlobDownload(blob, buildExportFilename(targetRepo, 'docx'));
      return;
    }
    case 'PDF_DOWNLOAD': {
      const { buildPdfBlob } = await import('../export/pdf-builder');
      const blob = await buildPdfBlob(report);
      triggerBlobDownload(blob, buildExportFilename(targetRepo, 'pdf'));
      return;
    }
  }
}
