/**
 * Shared "save Blob to disk" trigger, reused by every export format
 * (CSV/JSON/XLSX/DOCX/PDF). Dependency-free — a temporary <a download>
 * element is the standard way to force a browser download from an
 * in-memory Blob without a server round-trip.
 */

/** Triggers a browser download of `blob` named `filename`. No return value — fire and forget. */
export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  // Firefox requires the element to be in the DOM before .click() works reliably.
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
