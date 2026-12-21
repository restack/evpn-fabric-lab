// Runs after `astro build`: proves the built site against the repository. Exits 1 with a list of problems.
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { LABS } from '../src/lib/catalog.ts';
import { parseMarkdown } from '../src/lib/markdown.ts';
import { README, START_SECTIONS, docRoute, renderedDocs } from '../src/lib/routes.ts';
import { GITHUB, readRepoFile, repoEntry, repoRoot } from '../src/lib/repo.ts';
import { checkCode, checkLinks, checkPrivate } from '../src/lib/verify.ts';

const dist = path.resolve('dist');
const base = `/${(process.env.SITE_BASE ?? '').replace(/^\/+|\/+$/g, '')}/`.replace(/^\/\/$/, '/');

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
  const code: { lang: string | null; value: string }[] = [];
  const visit = (node: { type: string; lang?: string | null; value?: string; children?: unknown[] }) => {
    if (node.type === 'code') code.push({ lang: node.lang ?? null, value: node.value! });
    for (const c of (node.children ?? []) as (typeof node)[]) visit(c);
  };
  visit(parseMarkdown(readRepoFile(file)));
  problems.push(...checkCode(route, html, code));
}

// The start page shows these README sections in full.
const readme = parseMarkdown(readRepoFile(README));
const readmeCode: { lang: string | null; value: string }[] = [];
let inSection = false;
for (const node of readme.children) {
  if (node.type === 'heading' && node.depth === 2) {
    const id = node.children.map((c) => ('value' in c ? c.value : '')).join('').toLowerCase().replace(/[^a-z0-9 -]/g, '').replace(/ /g, '-');
    inSection = (START_SECTIONS as readonly string[]).includes(id);
  }
  if (inSection && node.type === 'code') readmeCode.push({ lang: node.lang ?? null, value: node.value });
}
problems.push(...checkCode('/start/', pages.get('/start/') ?? '', readmeCode));

// Nothing from the build machine reaches the site or its sources: the checkout path, the home directory and
// the Git identity. EFL_SITE_PRIVATE_TERMS can name a file outside the repository with more terms, one per line,
// so the list of private names never has to be written into the repository itself.
const forbidden = [repoRoot.replace(/\/$/, ''), homedir()];
if (process.env.EFL_SITE_PRIVATE_TERMS) {
  forbidden.push(...readFileSync(process.env.EFL_SITE_PRIVATE_TERMS, 'utf8').split('\n').map((t) => t.trim()).filter(Boolean));
}
try {
  const email = execFileSync('git', ['config', 'user.email'], { encoding: 'utf8' }).trim();
  if (email) forbidden.push(email);
} catch {
  // No Git identity configured: nothing personal to look for.
}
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
