/**
 * Export filename builder.
 *
 * Convention: `ISMS-P_보고서_{targetRepo}_{다운로드 날짜:YYYY-MM-DD}.{ext}`.
 * targetRepo의 `/`는 `-`로 치환한다. 날짜는 분석 시각(metadata.analyzedAt)이
 * 아니라 "지금 내보내는 시점"의 로컬 날짜를 쓴다 — `now`는 테스트에서 날짜를
 * 고정할 수 있도록 주입 가능(기본값 = 호출 시점).
 */

/** Characters invalid in Windows/macOS filenames, plus path separators. */
const UNSAFE_FILENAME_CHARS = /[/\\:*?"<>|]/g;

/** Replaces unsafe filename characters with '-'. Defensive — extension is always a hardcoded literal today, but keep this in case that changes. */
function sanitizeForFilename(value: string): string {
  return value.replace(UNSAFE_FILENAME_CHARS, '-');
}

/** Date → 'YYYY-MM-DD' in local time (2-digit month/day, matches docx-builder.ts formatReportDate). */
function toDateStamp(date: Date): string {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

/** Builds the export filename base (no extension) — shared by all export formats, including PDF (see below). */
export function buildExportFilenameBase(targetRepo: string, now: Date = new Date()): string {
  return `ISMS-P_보고서_${sanitizeForFilename(targetRepo)}_${toDateStamp(now)}`;
}

/** Builds the export filename for a given file extension (no leading dot). */
export function buildExportFilename(
  targetRepo: string,
  extension: string,
  now: Date = new Date(),
): string {
  return `${buildExportFilenameBase(targetRepo, now)}.${sanitizeForFilename(extension)}`;
}
