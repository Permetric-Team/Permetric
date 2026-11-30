/** Preserve the actual exception when the UI limits an error to 300 characters. */
export function analyzerErrorMessage(code: number | null, stderr: string): string {
  const lines = stderr.trim().split(/\r?\n/).filter(line => line.trim());
  const cause = lines.at(-1)?.trim() || 'No diagnostic output from analyzer';
  return `analyzer exited ${code}: ${cause.slice(0, 240)}`;
}
