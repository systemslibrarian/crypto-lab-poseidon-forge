/**
 * The Python kit's starter and solutions are the page's own programs, byte for byte.
 * Regenerate with WRITE_PYTHON=1 npx vitest run src/challenge/python-sync.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';

vi.mock('crypto-lab-hidden-bit/experiments/style.css', () => ({}));

describe('Python kit sync', () => {
  it('python/starters and python/solutions hold PYTHON_STARTER, PYTHON_WORKED and PYTHON_CONTROL', async () => {
    const { PYTHON_CONTROL, PYTHON_STARTER, PYTHON_WORKED } = await import('../student-challenge');
    const files: [string, string][] = [['python/starters/recover.py', PYTHON_STARTER], ['python/solutions/worked.py', PYTHON_WORKED], ['python/solutions/control.py', PYTHON_CONTROL]];
    for (const [file, text] of files) {
      if (process.env.WRITE_PYTHON) writeFileSync(resolve(file), text);
      expect(readFileSync(resolve(file), 'utf8'), file).toBe(text);
    }
  });
});
