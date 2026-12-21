// Runs after `astro build`: proves the built site against the repository. Exits 1 with a list of problems.
import { execFileSync, spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import type { Root, RootContent } from 'mdast';
import { siteBase } from '../src/lib/base.ts';
import { LABS } from '../src/lib/catalog.ts';
import { parseMarkdown, sourceSections, type CodeBlock } from '../src/lib/markdown.ts';
import { README, START_SECTIONS, docRoute, renderedDocs } from '../src/lib/routes.ts';
import { GITHUB, readRepoFile, repoEntry, repoRoot } from '../src/lib/repo.ts';
import { checkCode, checkLinks, checkPrivate } from '../src/lib/verify.ts';

const dist = path.resolve('dist');
const base = siteBase(process.env.SITE_BASE);

function fences(nodes: (Root | RootContent)[]): CodeBlock[] {
  return nodes.flatMap((node) => {
    if (node.type === 'code') return [{ lang: node.lang ?? null, value: node.value }];
    return 'children' in node ? fences(node.children) : [];
  });
}

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = path.join(dir, name);
    return statSync(full).isDirectory() ? walk(full) : [full];
  });
}

const files = walk(dist).map((f) => `/${path.relative(dist, f).split(path.sep).join('/')}`);
const pages = new Map<string, string>();
const styles = new Map<string, string>();
for (const f of files) {
  if (f.endsWith('/index.html')) pages.set(f.slice(0, -'index.html'.length), readFileSync(path.join(dist, f), 'utf8'));
  if (f.endsWith('.css')) styles.set(f, readFileSync(path.join(dist, f), 'utf8'));
}

const problems: string[] = [];
problems.push(...checkLinks({ base, pages, files: new Set(files), styles, tracked: (p) => repoEntry(p) !== null, github: GITHUB }));

// Search results are links too.
const index = JSON.parse(readFileSync(path.join(dist, 'search.json'), 'utf8')) as { u: string }[];
const searchPage = `<html>${index.map((e) => `<a href="${e.u}"></a>`).join('')}</html>`;
problems.push(...checkLinks({ base, pages: new Map([...pages, ['/search.json', searchPage]]), files: new Set(files), styles: new Map(), tracked: () => true, github: GITHUB }).filter((p) => p.startsWith('/search.json')));

// Each lab directory and each rendered document has a page, and its code reaches the page unchanged.
const wanted = new Map(renderedDocs().map((f) => [docRoute(f)!.route, f]));
for (const lab of LABS) if (!pages.has(`/labs/${lab.id}/`)) problems.push(`labs/${lab.id} has no page`);
for (const [route, file] of wanted) {
  const html = pages.get(route);
  if (!html) {
    problems.push(`${file} has no page at ${route}`);
    continue;
  }
  problems.push(...checkCode(route, html, fences([parseMarkdown(readRepoFile(file))])));
}

// The start page shows these README sections in full.
const startSections = sourceSections(parseMarkdown(readRepoFile(README))).filter((s) => (START_SECTIONS as readonly string[]).includes(s.id));
problems.push(...checkCode('/start/', pages.get('/start/') ?? '', fences(startSections.flatMap((s) => s.nodes))));

// Nothing from the build machine reaches the site or its sources: the checkout path, the home directory and
// the Git identity. EFL_SITE_PRIVATE_TERMS can name a file outside the repository with more terms, one per line,
// so the list of private names never has to be written into the repository itself.
const forbidden = [repoRoot.replace(/\/$/, ''), homedir()];
if (process.env.EFL_SITE_PRIVATE_TERMS) {
  forbidden.push(...readFileSync(process.env.EFL_SITE_PRIVATE_TERMS, 'utf8').split('\n').map((t) => t.trim()).filter(Boolean));
}
const email = spawnSync('git', ['-C', repoRoot, 'config', 'user.email'], { encoding: 'utf8' });
if (email.error) throw email.error;
if (email.status !== 0 && email.status !== 1) throw new Error(`git config user.email exited ${email.status}: ${email.stderr.trim()}`);
if (email.stdout.trim()) forbidden.push(email.stdout.trim());
const own = execFileSync('git', ['-C', repoRoot, 'ls-files', '--cached', '--others', '--exclude-standard', '.site'], { encoding: 'utf8' })
  .split('\n')
  .filter(Boolean);
const texts = [
  ...files.filter((f) => /\.(html|css|json|svg|js)$/.test(f)).map((f) => [f, path.join(dist, f)]),
  ...own.map((f) => [f, path.join(repoRoot, f)]),
];
for (const [name, full] of texts) problems.push(...checkPrivate(name, readFileSync(full, 'utf8'), forbidden));

if (problems.length) {
  console.error(`verify-dist: ${problems.length} problem(s)\n${problems.join('\n')}`);
  process.exit(1);
}
console.log(`verify-dist: ${pages.size} pages, ${files.length} files, ${wanted.size} documents and ${index.length} search entries check out under base ${base}`);
