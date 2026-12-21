// Checks on the built site. Pure functions over the files in dist/, so the tests can feed them small pages.

export interface Built {
  base: string;
  // Route such as /labs/01-l3-clos/ mapped to its HTML.
  pages: Map<string, string>;
  // Every file in dist/, as a path from the site root such as /_astro/x.css.
  files: Set<string>;
  styles: Map<string, string>;
  tracked: (path: string) => boolean;
  github: string;
}

const ATTR = /\s(?:href|src)="([^"]*)"/g;
const ID = /\sid="([^"]+)"/g;
const CSS_URL = /url\((['"]?)([^'")]+)\1\)/g;

export function decode(html: string): string {
  return html
    .replace(/<[^>]+>/g, '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&(lt|gt|quot|apos|amp);/g, (_, n) => ({ lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' })[n as 'lt']);
}

export function ids(html: string): Set<string> {
  return new Set([...html.matchAll(ID)].map((m) => decode(m[1])));
}

export function checkLinks(site: Built): string[] {
  const problems: string[] = [];
  const idCache = new Map<string, Set<string>>();
  const idsOf = (route: string) => {
    if (!idCache.has(route)) idCache.set(route, ids(site.pages.get(route) ?? ''));
    return idCache.get(route)!;
  };
  const sourcePrefix = new RegExp(`^${site.github.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/(?:blob|tree)/main/([^#]+)`);
  const base = site.base.replace(/\/$/, '');

  const internal = (from: string, url: string) => {
    if (!url.startsWith(`${base}/`)) return problems.push(`${from}: ${url} is outside the base path ${site.base}`);
    const [path, anchor] = decode(url).slice(base.length).split('#');
    const route = path.split('?')[0];
    if (route.endsWith('/')) {
      if (!site.pages.has(route)) return problems.push(`${from}: ${url} has no page`);
      if (anchor && !idsOf(route).has(anchor)) problems.push(`${from}: ${url} has no #${anchor}`);
    } else if (!site.files.has(route)) {
      problems.push(`${from}: ${url} is not a built file`);
    }
  };

  for (const [route, html] of site.pages) {
    for (const [, raw] of html.matchAll(ATTR)) {
      const url = decode(raw);
      if (url.startsWith('#')) {
        if (url.length > 1 && !idsOf(route).has(url.slice(1))) problems.push(`${route}: ${url} is not on the page`);
      } else if (url.startsWith('/')) {
        internal(route, url);
      } else if (/^https?:/.test(url)) {
        const source = url.match(sourcePrefix);
        if (source && !site.tracked(decodeURIComponent(source[1]))) problems.push(`${route}: ${url} names an uncommitted file`);
      } else if (!/^(mailto:|data:)/.test(url)) {
        problems.push(`${route}: relative URL ${url} breaks under another base path`);
      }
    }
  }
  for (const [file, css] of site.styles) {
    for (const [, , url] of css.matchAll(CSS_URL)) {
      if (url.startsWith('data:') || url.startsWith('#')) continue;
      if (!url.startsWith('/')) problems.push(`${file}: relative url(${url})`);
      else internal(file, url);
    }
  }
  return problems;
}

// Every fenced block in the source must reach the page unchanged, so a copied command is the command in Git.
export function checkCode(route: string, html: string, expected: { lang: string | null; value: string }[]): string[] {
  const shown = [
    ...[...html.matchAll(/<figure class="code"(?![^>]*data-curated)[^>]*>[\s\S]*?<code[^>]*>([\s\S]*?)<\/code>/g)].map((m) => ({ mermaid: false, text: decode(m[1]).replace(/\n$/, '') })),
    ...[...html.matchAll(/<pre class="diagram-source">([\s\S]*?)<\/pre>/g)].map((m) => ({ mermaid: true, text: decode(m[1]).replace(/\n$/, '') })),
  ];
  const problems: string[] = [];
  const want = (mermaid: boolean) => expected.filter((c) => (c.lang === 'mermaid') === mermaid).map((c) => c.value);
  for (const mermaid of [false, true]) {
    const got = shown.filter((s) => s.mermaid === mermaid).map((s) => s.text);
    const exp = want(mermaid);
    if (got.length !== exp.length) {
      problems.push(`${route}: shows ${got.length} ${mermaid ? 'diagrams' : 'code blocks'}, the source has ${exp.length}`);
      continue;
    }
    got.forEach((text, i) => {
      if (text !== exp[i]) problems.push(`${route}: ${mermaid ? 'diagram' : 'code block'} ${i + 1} differs from the source`);
    });
  }
  return problems;
}

export function checkPrivate(name: string, text: string, forbidden: string[]): string[] {
  const lower = text.toLowerCase();
  return forbidden.filter((f) => lower.includes(f.toLowerCase())).map((f) => `${name}: contains "${f}"`);
}
