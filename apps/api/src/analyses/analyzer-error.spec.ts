import { analyzerErrorMessage } from './analyzer-error';

describe('analyzer error diagnostics', () => {
  it('keeps the exception instead of a truncated traceback header', () => {
    const trace = 'Traceback (most recent call last):\r\n' + '  File "long/path.py", line 1\r\n'.repeat(30)
      + "ModuleNotFoundError: No module named 'hcl2'\r\n";
    expect(analyzerErrorMessage(1, trace)).toContain("ModuleNotFoundError: No module named 'hcl2'");
    expect(analyzerErrorMessage(1, trace).length).toBeLessThan(300);
  });

  it('handles empty stderr', () => {
    expect(analyzerErrorMessage(null, '')).toContain('No diagnostic output');
  });
});
