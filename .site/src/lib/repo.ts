import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';

export const GITHUB = 'https://github.com/restack/evpn-fabric-lab';
const BRANCH = 'main';

// astro.config.mjs sets this before any page module loads. Scripts and tests run from .site/.
export const repoRoot = process.env.EFL_SITE_REPO_ROOT ?? path.resolve(process.cwd(), '..');

export function readRepoFile(file: string): string {
  return readFileSync(path.join(repoRoot, file), 'utf8');
}

let tracked: Set<string> | undefined;

// Pages and source links come from committed files only, so a local scratch file never reaches the site.
function trackedFiles(): Set<string> {
  tracked ??= new Set(
    execFileSync('git', ['-C', repoRoot, 'ls-files', '-z'], { encoding: 'utf8' }).split('\0').filter(Boolean),
  );
  return tracked;
}

export type RepoEntry = 'file' | 'dir';

export function repoEntry(file: string): RepoEntry | null {
  const files = trackedFiles();
  const clean = file.replace(/\/$/, '');
  if (files.has(clean)) return 'file';
  const prefix = `${clean}/`;
  for (const f of files) if (f.startsWith(prefix)) return 'dir';
  return null;
}

export function listRepoFiles(pattern: RegExp): string[] {
  return [...trackedFiles()].filter((f) => pattern.test(f)).sort();
}

export function sourceUrl(file: string, entry: RepoEntry = 'file'): string {
  const clean = file.replace(/\/$/, '');
  return clean ? `${GITHUB}/${entry === 'dir' ? 'tree' : 'blob'}/${BRANCH}/${clean}` : GITHUB;
}
