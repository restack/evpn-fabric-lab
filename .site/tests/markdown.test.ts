import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderMarkdown } from '../src/lib/markdown.ts';
import { decode } from '../src/lib/verify.ts';

const FROM = 'labs/01-l3-clos/README.md';
const render = (md: string, base = '/') => renderMarkdown(FROM, md, base);

test('heading IDs match the anchors GitHub generates', () => {
  const doc = render("# Lab 04 · Title\n\n## Case A · Route between subnets\n\n### Learn B's MAC, then its IP address\n\n## Case A · Route between subnets\n");
  assert.equal(doc.title, 'Lab 04 · Title');
  assert.deepEqual(
    doc.headings.map((h) => h.id),
    ['case-a--route-between-subnets', 'learn-bs-mac-then-its-ip-address', 'case-a--route-between-subnets-1'],
  );
  assert.match(doc.html, /<h2 id="case-a--route-between-subnets">/);
});

test('code reaches the page byte for byte', () => {
  const value = 'jq -r \'.[] | select(.x < 3 && .y > "a")\' "$run/x.json"\n\tdone & echo <tag>';
  const doc = render(`# T\n\n\`\`\`bash\n${value}\n\`\`\`\n`);
  const code = doc.html.match(/<code[^>]*>([\s\S]*?)<\/code>/)![1];
  assert.equal(decode(code).replace(/\n$/, ''), value);
  assert.match(doc.html, /<figure class="code" data-lang="bash">/);
  assert.deepEqual(doc.code, [{ lang: 'bash', value }]);
});

test('Mermaid source becomes a diagram the browser draws', () => {
  const doc = render('# T\n\n```mermaid\nflowchart LR\n    a --> b\n```\n');
  assert.match(doc.html, /<figure class="diagram" data-diagram="">/);
  assert.match(doc.html, /<pre class="diagram-source">flowchart LR\n {4}a --> b\n<\/pre>/);
});

test('tables scroll inside a labelled region', () => {
  const doc = render('# T\n\n| Port | Requests |\n| --- | ---: |\n| `eth1` | 5 |\n');
  assert.match(doc.html, /<div class="scroll table-scroll" role="region" aria-label="Table: Port, Requests">/);
  assert.match(doc.html, /<td align="right">5<\/td>/);
});

test('links take the base path and source links point at GitHub', () => {
  const doc = render('# T\n\nSee [the guide](../../docs/clean-host.md#one-uplink-cut) and [a capture](../../tests/fixtures/phase0.pcap).\n', '/evpn-fabric-lab/');
  assert.match(doc.html, /href="\/evpn-fabric-lab\/reference\/clean-host\/#one-uplink-cut"/);
  assert.match(doc.html, /href="https:\/\/github.com\/restack\/evpn-fabric-lab\/blob\/main\/tests\/fixtures\/phase0.pcap" class="src"/);
});

test('an embedded image is served from its repository path', () => {
  const doc = renderMarkdown('README.md', '# ![EVPN Fabric Lab](docs/images/fabric.svg)\n', '/sub/');
  assert.deepEqual(doc.images, ['docs/images/fabric.svg']);
  assert.match(doc.title, /EVPN Fabric Lab/);
});

test('a line break in a table cell renders, other raw HTML stops the build', () => {
  assert.match(render('# T\n\n| A |\n| --- |\n| x<br>y |\n').html, /x<br>\s*y/);
  assert.throws(() => render('# T\n\n<div>raw</div>\n'), /raw HTML/);
});

test('a document needs a level-one heading', () => {
  assert.throws(() => render('## Only a section\n'), /no level-one heading/);
});

test('sections split at level-two headings', () => {
  const doc = render('# T\n\nIntro text.\n\n## One\n\nA\n\n### Sub\n\nB\n\n## Two\n\nC\n');
  assert.equal(doc.intro, 'Intro text.');
  assert.deepEqual(doc.sections.map((s) => s.id), ['one', 'two']);
  assert.match(doc.sections[0].html, /Sub/);
  assert.doesNotMatch(doc.sections[0].html, /<p>C<\/p>/);
});
