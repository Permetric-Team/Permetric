/**
 * CSV builder — control rows (sheet 1) only. Findings (sheet 2) are XLSX-only,
 * since CSV has no concept of multiple sheets (per handoff doc's data mapping).
 *
 * UTF-8 BOM is required: without it, Korean text renders as garbled characters
 * when the file is opened in Korean-locale Windows Excel.
 */
import { CONTROL_ROW_HEADERS, type ControlRow } from './flatten';

const UTF8_BOM = '\uFEFF';
const FIELD_SEPARATOR = ',';
const LINE_BREAK = '\r\n';

/** Quotes a field if it contains a comma, quote, or newline; doubles internal quotes. */
function escapeCsvField(value: string | number): string {
  const str = String(value);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

const CONTROL_ROW_KEYS = Object.keys(CONTROL_ROW_HEADERS) as (keyof ControlRow)[];

/** Serializes control rows to a CSV string (header row + data rows, no trailing newline). */
export function buildControlRowsCsv(rows: readonly ControlRow[]): string {
  const headerLine = CONTROL_ROW_KEYS.map((key) => escapeCsvField(CONTROL_ROW_HEADERS[key])).join(
    FIELD_SEPARATOR,
  );
  const dataLines = rows.map((row) =>
    CONTROL_ROW_KEYS.map((key) => escapeCsvField(row[key])).join(FIELD_SEPARATOR),
  );
  return [headerLine, ...dataLines].join(LINE_BREAK);
}

/** Wraps the CSV string as a downloadable Blob, with the BOM Korean Excel needs. */
export function buildControlRowsCsvBlob(rows: readonly ControlRow[]): Blob {
  const csv = UTF8_BOM + buildControlRowsCsv(rows);
  return new Blob([csv], { type: 'text/csv;charset=utf-8' });
}
