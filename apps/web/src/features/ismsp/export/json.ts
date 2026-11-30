/**
 * JSON export — the raw `IsmsPReport` response, unmodified. No flatten.ts
 * involvement: this format exists precisely to expose the original shape.
 */
import type { IsmsPReport } from '../api/types';

/** Wraps the report as a downloadable, pretty-printed JSON Blob. */
export function buildReportJsonBlob(report: IsmsPReport): Blob {
  const json = JSON.stringify(report, null, 2);
  return new Blob([json], { type: 'application/json;charset=utf-8' });
}
