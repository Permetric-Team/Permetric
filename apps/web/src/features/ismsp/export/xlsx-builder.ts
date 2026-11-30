/**
 * XLSX export builder.
 *
 * `exceljs` is loaded with `await import()` *inside* buildXlsxBlob, not at
 * module top-level — a static import would add ~900KB to the initial bundle
 * even for users who never export XLSX.
 *
 * Sheet layout (3 sheets):
 *   시트 1 통제항목      — one row per control (101, NONE included)
 *   시트 2 자동분석 결과 — same columns as 시트 1, filtered to isAutoAnalyzed
 *                         controls only (coverageLevel !== NONE, 14 of 101)
 *   시트 3 탐지결과      — one row per finding; controlId로 시트 1/2와 연계 가능
 *                         (별도 join/수식 없음, 공통 식별자 컬럼만 존재)
 * Header row is bold + frozen, per the doc's requirement.
 *
 * Per-column width is presentation-only — it does not touch row data,
 * headers, or ordering from flatten.ts. Widths are content-based buckets
 * (NARROW/MEDIUM/WIDE). No wrapText on data cells (헤더 행 wrap만 유지).
 */
import type { IsmsPControlResult } from '../api/types';
import {
  CONTROL_ROW_HEADERS,
  FINDING_ROW_HEADERS,
  buildAutoAnalyzedControlRows,
  buildControlRows,
  buildFindingRows,
  type ControlRow,
  type FindingRow,
} from './flatten';

const CONTROL_SHEET_NAME = '통제항목';
const AUTO_ANALYZED_SHEET_NAME = '자동분석 결과';
const FINDING_SHEET_NAME = '탐지결과';

const NARROW = 12;
const MEDIUM = 22;
const WIDE = 45;

/** 시트 1·2(ControlRow) 컬럼별 폭. */
const CONTROL_COLUMN_WIDTH: Record<keyof ControlRow, number> = {
  controlId: NARROW,
  controlNameKo: MEDIUM,
  coverageLevel: 15,
  status: NARROW,
  relatedRiskDetected: NARROW,
  inputState: NARROW,
  missingInputs: MEDIUM,
  autoScopeChecked: MEDIUM,
  autoScopeResult: MEDIUM,
  judgmentReasonKo: WIDE,
  explanationKo: WIDE,
  explanationSource: 16,
  remediationKo: WIDE,
  manualCheckpoints: WIDE,
  requiredEvidence: WIDE,
  relatedRegulations: WIDE,
  findingsCount: NARROW,
};

/** 시트 3(FindingRow) 컬럼별 폭. */
const FINDING_COLUMN_WIDTH: Record<keyof FindingRow, number> = {
  controlId: NARROW,
  role: NARROW,
  findingId: MEDIUM,
  rule: MEDIUM,
  titleKo: WIDE,
  tier: NARROW,
  severity: NARROW,
  principal: MEDIUM,
  resources: MEDIUM,
  actions: MEDIUM,
  evidenceStandard: MEDIUM,
  evidenceTechnique: MEDIUM,
  evidenceSourceType: NARROW,
};

/** Adds one worksheet from a flat row array, bold header + frozen header row + autofilter. */
function addSheet<T extends object>(
  workbook: import('exceljs').Workbook,
  sheetName: string,
  headers: Record<keyof T, string>,
  rows: readonly T[],
  columnWidth: Record<keyof T, number>,
): void {
  const keys = Object.keys(headers) as (keyof T)[];
  const sheet = workbook.addWorksheet(sheetName);
  sheet.columns = keys.map((key) => ({
    header: headers[key],
    key: String(key),
    width: columnWidth[key],
  }));
  rows.forEach((row) => sheet.addRow(row));

  const headerRow = sheet.getRow(1);
  headerRow.font = { bold: true };
  headerRow.alignment = { vertical: 'middle', wrapText: true };
  sheet.views = [{ state: 'frozen', ySplit: 1 }];
  sheet.autoFilter = {
    from: { row: 1, column: 1 },
    to: { row: 1, column: keys.length },
  };
}

/** Builds the three-sheet XLSX workbook and returns it as a downloadable Blob. */
export async function buildXlsxBlob(controls: readonly IsmsPControlResult[]): Promise<Blob> {
  const { default: ExcelJS } = await import('exceljs');
  const workbook = new ExcelJS.Workbook();

  addSheet<ControlRow>(
    workbook,
    CONTROL_SHEET_NAME,
    CONTROL_ROW_HEADERS,
    buildControlRows(controls),
    CONTROL_COLUMN_WIDTH,
  );
  addSheet<ControlRow>(
    workbook,
    AUTO_ANALYZED_SHEET_NAME,
    CONTROL_ROW_HEADERS,
    buildAutoAnalyzedControlRows(controls),
    CONTROL_COLUMN_WIDTH,
  );
  addSheet<FindingRow>(
    workbook,
    FINDING_SHEET_NAME,
    FINDING_ROW_HEADERS,
    buildFindingRows(controls),
    FINDING_COLUMN_WIDTH,
  );

  const buffer = await workbook.xlsx.writeBuffer();
  return new Blob([buffer], {
    type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  });
}
