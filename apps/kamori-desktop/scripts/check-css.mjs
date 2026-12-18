// Builds the real stylesheet and asserts that the utilities the pages use are in it.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const out = mkdtempSync(join(tmpdir(), 'kamori-desktop-css-'));
try {
  const built = spawnSync('bunx', ['vite', 'build', '--outDir', out, '--emptyOutDir'], { cwd: root, encoding: 'utf8' });
  if (built.status !== 0) throw new Error(built.stderr || built.stdout);
  if (/warn/i.test(built.stdout + built.stderr)) throw new Error(`build warnings:\n${built.stdout}${built.stderr}`);
  const dir = join(out, 'assets');
  const css = readdirSync(dir).filter(f => f.endsWith('.css')).map(f => readFileSync(join(dir, f), 'utf8')).join('\n');
  // Selectors that must exist: [class used in the app, a fragment of its CSS].
  const expected = [
    ['flex', '.flex{'],
    ['rounded-xl', '.rounded-xl{'],
    ['md:grid-cols-2', 'md\\:grid-cols-2'],
    ['fixed', '.fixed{'],
    ['z-50', '.z-50{'],
    ['bg-paper', '.bg-paper{'],
    ['text-slate', '.text-slate{'],
    ['font-heading', '.font-heading{'],
    ['animate-fade-slide', '.animate-fade-slide{'],
  ];
  const missing = expected.filter(([, frag]) => !css.replace(/\s+/g, '').includes(frag)).map(([name]) => name);
  if (missing.length) throw new Error(`utilities missing from the built CSS: ${missing.join(', ')}`);
  const colors = css.replace(/\s+/g, '');
  if (!/0f8b6d|f4f0e8/i.test(colors)) throw new Error('custom theme colors are missing from the built CSS');
  console.log(`css ok: ${expected.length} utilities present`);
} finally {
  rmSync(out, { recursive: true, force: true });
}
