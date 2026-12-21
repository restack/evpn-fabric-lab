import path from 'node:path';
import { listRepoFiles, repoEntry, sourceUrl } from './repo.ts';

export type Section = 'labs' | 'concepts' | 'reference';

interface Rule {
  pattern: RegExp;
  route: (m: RegExpMatchArray) => string;
  section: Section;
}

// Each repository document that becomes a page, and where it lives on the site.
const RULES: Rule[] = [
  { pattern: /^labs\/([^/]+)\/README\.md$/, route: (m) => `/labs/${m[1]}/`, section: 'labs' },
  { pattern: /^labs\/([^/]+)\/([^/]+)\.md$/, route: (m) => `/labs/${m[1]}/${m[2]}/`, section: 'labs' },
  { pattern: /^docs\/concepts\/([^/]+)\.md$/, route: (m) => `/concepts/${m[1]}/`, section: 'concepts' },
  { pattern: /^docs\/(clean-host|compatibility|integration-results)\.md$/, route: (m) => `/reference/${m[1]}/`, section: 'reference' },
  { pattern: /^docs\/adr\/([^/]+)\.md$/, route: (m) => `/reference/adr/${m[1]}/`, section: 'reference' },
  { pattern: /^docs\/releases\/([^/]+)\.md$/, route: (m) => `/reference/releases/${m[1]}/`, section: 'reference' },
  { pattern: /^images\/frr-mh\/README\.md$/, route: () => '/reference/frr-mh-build/', section: 'reference' },
  { pattern: /^tests\/fixtures\/README\.md$/, route: () => '/reference/fixtures/', section: 'reference' },
];

export function docRoute(file: string): { route: string; section: Section } | null {
  for (const rule of RULES) {
    const m = file.match(rule.pattern);
    if (m) return { route: rule.route(m), section: rule.section };
  }
  return null;
}

export function renderedDocs(): string[] {
  return listRepoFiles(/\.md$/).filter((f) => docRoute(f));
}

// The start page renders these README sections in place, so links to them stay on the site.
export const README = 'README.md';
export const START_SECTIONS = ['read-a-packet', 'prepare-the-host', 'follow-one-path', 'inspect-a-run', 'test-changes'] as const;

function readmeRoute(anchor: string | undefined): { route: string; anchor?: string } | null {
  if (!anchor) return { route: '/' };
  if (anchor === 'choose-a-lab') return { route: '/labs/' };
  if ((START_SECTIONS as readonly string[]).includes(anchor)) return { route: '/start/', anchor };
  return null;
}

export type Target =
  | { kind: 'page'; route: string; anchor?: string; file: string }
  | { kind: 'source'; url: string; file: string; anchor?: string }
  | { kind: 'external'; url: string };

export class LinkError extends Error {}

// Resolves a link written in repository Markdown at `from` the way GitHub would, then points it at the site.
export function resolveLink(from: string, url: string): Target {
  if (/^[a-z][a-z0-9+.-]*:/i.test(url)) return { kind: 'external', url };
  const hash = url.indexOf('#');
  const rawPath = hash === -1 ? url : url.slice(0, hash);
  const anchor = hash === -1 ? undefined : url.slice(hash + 1) || undefined;
  const file = rawPath ? path.posix.normalize(path.posix.join(path.posix.dirname(from), rawPath)) : from;
  if (file.startsWith('..')) throw new LinkError(`${from}: ${url} leaves the repository`);
  const clean = file.replace(/\/$/, '').replace(/^\.$/, '');

  if (clean === README) {
    const target = readmeRoute(anchor);
    if (target) return { kind: 'page', file: README, ...target };
  }
  const doc = docRoute(clean) ?? docRoute(`${clean}/README.md`);
  if (doc) {
    const docFile = docRoute(clean) ? clean : `${clean}/README.md`;
    return { kind: 'page', route: doc.route, anchor, file: docFile };
  }
  const entry = clean === '' ? 'dir' : repoEntry(clean);
  if (!entry) throw new LinkError(`${from}: ${url} points to ${clean}, which is not a committed file`);
  return { kind: 'source', url: sourceUrl(clean, entry) + (anchor ? `#${anchor}` : ''), file: clean, anchor };
}

export function withBase(base: string, route: string): string {
  if (!route.startsWith('/')) return route;
  return `${base.replace(/\/$/, '')}${route}`;
}
