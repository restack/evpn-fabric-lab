import GithubSlugger from 'github-slugger';
import type { Element, ElementContent, Root as HastRoot, RootContent as HastContent } from 'hast';
import type { Code, Heading as MdHeading, Root, RootContent } from 'mdast';
import { toString } from 'mdast-util-to-string';
import remarkGfm from 'remark-gfm';
import remarkParse from 'remark-parse';
import remarkRehype from 'remark-rehype';
import rehypeStringify from 'rehype-stringify';
import { unified } from 'unified';
import { resolveLink, withBase, type Target } from './routes.ts';

type RepoLink = Exclude<Target, { kind: 'external' }>;

export interface Heading {
  depth: number;
  text: string;
  id: string;
}

export interface CodeBlock {
  lang: string | null;
  value: string;
}

export interface Section {
  id: string;
  title: string;
  html: string;
}

export interface RenderedDoc {
  file: string;
  title: string;
  html: string;
  intro: string;
  headings: Heading[];
  ids: Set<string>;
  links: RepoLink[];
  images: string[];
  code: CodeBlock[];
  sections: Section[];
}

const parser = unified().use(remarkParse).use(remarkGfm);
const toHtml = unified().use(remarkRehype).use(rehypeReadingBlocks).use(rehypeStringify);

export function parseMarkdown(text: string): Root {
  return parser.parse(text);
}

function slugHeadings(tree: Root): Map<MdHeading, Heading> {
  const slugger = new GithubSlugger();
  const out = new Map<MdHeading, Heading>();
  walk(tree, (node) => {
    if (node.type !== 'heading') return;
    const text = toString(node);
    out.set(node, { depth: node.depth, text, id: slugger.slug(text) });
  });
  return out;
}

export function headingIds(tree: Root): Heading[] {
  return [...slugHeadings(tree).values()];
}

export interface SourceSection {
  id: string;
  title: string;
  nodes: RootContent[];
}

export function sourceSections(tree: Root): SourceSection[] {
  const slugs = slugHeadings(tree);
  const sections: SourceSection[] = [];
  let open: SourceSection | undefined;
  for (const node of tree.children) {
    if (node.type === 'heading' && node.depth <= 2) {
      open = node.depth === 2 ? { id: slugs.get(node)!.id, title: plain(toString(node)), nodes: [] } : undefined;
      if (open) sections.push(open);
    }
    open?.nodes.push(node);
  }
  return sections;
}

type AnyNode = Root | RootContent;

function walk(node: AnyNode, visit: (node: AnyNode) => void): void {
  visit(node);
  if ('children' in node) for (const child of node.children) walk(child, visit);
}

function plain(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

export function renderMarkdown(file: string, text: string, base: string): RenderedDoc {
  const tree = parseMarkdown(text);
  const slugs = slugHeadings(tree);
  const headings = [...slugs.values()];
  const links: RepoLink[] = [];
  const images: string[] = [];
  const code: CodeBlock[] = [];

  walk(tree, (node) => {
    switch (node.type) {
      case 'heading':
        node.data = { ...node.data, hProperties: { id: slugs.get(node)!.id } };
        break;
      case 'link':
      case 'definition': {
        const target = resolveLink(file, node.url);
        if (target.kind === 'page') {
          node.url = withBase(base, target.route) + (target.anchor ? `#${target.anchor}` : '');
          links.push(target);
        } else {
          node.url = target.url;
          if (target.kind === 'source') links.push(target);
          node.data = { ...node.data, hProperties: { className: [target.kind === 'source' ? 'src' : 'ext'] } };
        }
        break;
      }
      case 'image': {
        const target = resolveLink(file, node.url);
        if (target.kind !== 'source') throw new Error(`${file}: image ${node.url} must be a committed file`);
        images.push(target.file);
        node.url = withBase(base, `/source/${target.file}`);
        break;
      }
      case 'code':
        code.push({ lang: node.lang ?? null, value: node.value });
        break;
      case 'html':
        // GitHub tables need <br> for a line break inside a cell.
        if (!/^<br\s*\/?>$/i.test(node.value)) throw new Error(`${file}: raw HTML is not rendered on the site: ${node.value.slice(0, 60)}`);
        (node as unknown as { type: string }).type = 'break';
        break;
    }
  });

  const children = tree.children;
  const h1 = children.findIndex((n) => n.type === 'heading' && n.depth === 1);
  if (h1 === -1) throw new Error(`${file}: no level-one heading`);
  const title = plain(toString(children[h1]));
  const body = children.filter((_, i) => i !== h1);
  const firstParagraph = body.find((n) => n.type === 'paragraph');
  const sections: Section[] = sourceSections(tree).map((s) => ({ id: s.id, title: s.title, html: render(s.nodes) }));

  return {
    file,
    title,
    html: render(body),
    intro: firstParagraph ? plain(toString(firstParagraph)) : '',
    headings: headings.filter((h) => h.depth === 2 || h.depth === 3),
    ids: new Set(headings.map((h) => h.id)),
    links,
    images,
    code,
    sections,
  };
}

function render(nodes: RootContent[]): string {
  const root: Root = { type: 'root', children: nodes };
  return toHtml.stringify(toHtml.runSync(root) as HastRoot);
}

function el(tagName: string, properties: Element['properties'], children: ElementContent[] = []): Element {
  return { type: 'element', tagName, properties, children };
}

function text(value: string): ElementContent {
  return { type: 'text', value };
}

function headingLink(id: string): Element {
  return el('a', { className: ['anchor'], href: `#${id}`, ariaHidden: 'true', tabIndex: -1 }, [text('#')]);
}

export function sectionHeadingHtml(id: string, title: string): string {
  return toHtml.stringify({ type: 'root', children: [el('h2', { id }, [headingLink(id), text(title)])] });
}

function textOf(node: HastContent | ElementContent): string {
  if (node.type === 'text') return node.value;
  return 'children' in node ? node.children.map((c) => textOf(c as ElementContent)).join('') : '';
}

function rehypeReadingBlocks() {
  return (tree: HastRoot) => {
    tree.children = tree.children.map((node) => readingBlock(node));
  };
}

function readingBlock(node: HastContent): HastContent {
  if (node.type !== 'element') return node;
  if (node.tagName === 'p' && node.children.length === 1) {
    const image = node.children[0];
    if (image.type === 'element' && image.tagName === 'img' && typeof image.properties.src === 'string') {
      return el('a', { className: ['full-image'], href: image.properties.src }, [image, text('Open full size')]);
    }
  }
  if (/^h[2-4]$/.test(node.tagName) && node.properties.id) {
    const id = String(node.properties.id);
    node.children.unshift(headingLink(id));
    return node;
  }
  if (node.tagName === 'table') {
    const head = node.children.find((c): c is Element => c.type === 'element' && c.tagName === 'thead');
    const row = head?.children.find((c): c is Element => c.type === 'element' && c.tagName === 'tr');
    const cols = (row?.children ?? []).filter((c) => c.type === 'element').map((c) => textOf(c).trim());
    return el('div', { className: ['scroll', 'table-scroll'], role: 'region', ariaLabel: `Table: ${cols.join(', ')}` }, [node]);
  }
  if (node.tagName === 'pre') {
    const codeEl = node.children.find((c): c is Element => c.type === 'element' && c.tagName === 'code')!;
    const lang = String((codeEl.properties.className as string[] | undefined)?.[0] ?? '').replace(/^language-/, '');
    const source = textOf(codeEl).replace(/\n$/, '');
    if (lang === 'mermaid') {
      return el('figure', { className: ['diagram'], dataDiagram: '' }, [
        el('div', { className: ['scroll', 'diagram-scroll'] }, [el('pre', { className: ['diagram-source'] }, [text(source)])]),
      ]);
    }
    codeEl.children = [text(source)];
    return el('figure', { className: ['code'], dataLang: lang || 'text' }, [
      el('div', { className: ['code-bar'] }, [
        el('span', { className: ['code-lang'] }, [text(lang || 'text')]),
        el('button', { type: 'button', className: ['copy'], dataCopy: '', hidden: true }, [text('Copy')]),
      ]),
      el('pre', { className: ['scroll'] }, node.children),
    ]);
  }
  node.children = node.children.map((c) => readingBlock(c as HastContent) as ElementContent);
  return node;
}
