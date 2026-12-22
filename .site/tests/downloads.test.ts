import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { EVE_DOWNLOADS, EVE_DOWNLOAD_DIR, downloadPath, downloadProblems } from '../src/lib/downloads.ts';

const publicDir = path.resolve('public');

function served(root: string): string[] {
  const walk = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]));
  return walk(root).map((f) => `/${path.relative(root, f).split(path.sep).join('/')}`);
}

test('public/eve holds exactly the approved ZIPs with their digests', () => {
  assert.deepEqual(downloadProblems(publicDir, served(publicDir)), []);
  assert.deepEqual(served(path.join(publicDir, EVE_DOWNLOAD_DIR)).sort(), EVE_DOWNLOADS.map((d) => `/${d.file}`).sort());
});

test('a changed, missing or extra file under /eve/ is refused', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'efl-downloads-'));
  mkdirSync(path.join(root, EVE_DOWNLOAD_DIR), { recursive: true });
  writeFileSync(path.join(root, downloadPath('efl-native-base.zip')), 'not the approved bytes');
  writeFileSync(path.join(root, downloadPath('efl-native-base-setup.tar')), 'x');
  const problems = downloadProblems(root, served(root));
  assert.equal(problems.length, 3);
  assert.match(problems.join('\n'), /efl-native-base-setup\.tar is under \/eve\/ but not an approved download/);
  assert.match(problems.join('\n'), /efl-native-base\.zip is 22 bytes/);
  assert.match(problems.join('\n'), /efl-native-leaf3\.zip is missing/);
});
