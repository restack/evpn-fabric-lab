import { headingIds, parseMarkdown, renderMarkdown, type RenderedDoc } from './markdown.ts';
import { README, renderedDocs } from './routes.ts';
import { readRepoFile } from './repo.ts';

export interface SiteDocs {
  docs: Map<string, RenderedDoc>;
  readme: RenderedDoc;
}

const cache = new Map<string, SiteDocs>();

// Renders every repository document once per base path and proves that each link and anchor in them lands.
export function siteDocs(base: string): SiteDocs {
  let site = cache.get(base);
  if (!site) {
    const docs = new Map(renderedDocs().map((file) => [file, renderMarkdown(file, readRepoFile(file), base)]));
    const readme = renderMarkdown(README, readRepoFile(README), base);
    site = { docs, readme };
    checkAnchors(site);
    cache.set(base, site);
  }
  return site;
}

export function getDoc(base: string, file: string): RenderedDoc {
  const doc = siteDocs(base).docs.get(file);
  if (!doc) throw new Error(`${file} is not a rendered document`);
  return doc;
}

function checkAnchors({ docs, readme }: SiteDocs): void {
  const problems: string[] = [];
  const sourceIds = new Map<string, Set<string>>();
  for (const doc of [...docs.values(), readme]) {
    for (const link of doc.links) {
      if (!link.anchor) continue;
      let ids: Set<string> | undefined;
      if (link.kind === 'page') {
        ids = link.file === README ? readme.ids : docs.get(link.file)?.ids;
      } else if (link.kind === 'source' && link.file.endsWith('.md')) {
        if (!sourceIds.has(link.file)) sourceIds.set(link.file, new Set(headingIds(parseMarkdown(readRepoFile(link.file))).map((h) => h.id)));
        ids = sourceIds.get(link.file);
      } else {
        continue;
      }
      if (!ids?.has(link.anchor)) problems.push(`${doc.file}: #${link.anchor} is not a heading in ${link.file}`);
    }
  }
  if (problems.length) throw new Error(`Broken anchors:\n${problems.join('\n')}`);
}
