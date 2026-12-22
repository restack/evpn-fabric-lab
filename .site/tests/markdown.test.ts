import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseMarkdown, renderMarkdown, sourceSections } from '../src/lib/markdown.ts';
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

test('heading IDs keep inline code, emphasis, link text and underscores', () => {
  const md = '# T\n\n## Set `EFL_BFD=1` for *one* [run](x.md)\n\n## The `vx0` entry\n\n## The `vx0` entry\n';
  const ids = ['set-efl_bfd1-for-one-run', 'the-vx0-entry', 'the-vx0-entry-1'];
  assert.deepEqual(render(md.replace('x.md', '../02-static-vxlan/README.md')).headings.map((h) => h.id), ids);
  assert.deepEqual(sourceSections(parseMarkdown(md)).map((s) => s.id), ids);
});

test('source sections run from a level-two heading to the next one', () => {
  const sections = sourceSections(parseMarkdown('# T\n\nIntro\n\n## One\n\n```sh\na\n```\n\n### Deeper\n\n- ```sh\n  b\n  ```\n\n## Two\n\n```sh\nc\n```\n'));
  assert.deepEqual(sections.map((s) => [s.id, s.title, s.nodes.length]), [['one', 'One', 4], ['two', 'Two', 2]]);
});

test('code reaches the page byte for byte', () => {
  const values = [
    'jq -r \'.[] | select(.x < 3 && .y > "a")\' "$run/x.json"\n\tdone & echo <tag>',
    'ping -c 3 198.51.100.1\n\n--- statistics ---\n',
    '\nleading blank line',
    'two trailing blank lines\n\n',
    'trailing spaces  \n\tand a tab\t',
    '',
  ];
  for (const value of values) {
    const doc = render(`# T\n\n\`\`\`bash\n${value}\n\`\`\`\n`);
    const code = doc.html.match(/<code[^>]*>([\s\S]*?)<\/code>/)![1];
    assert.equal(decode(code), value);
    assert.deepEqual(doc.code, [{ lang: 'bash', value }]);
  }
  assert.match(render('# T\n\n```bash\nx\n```\n').html, /<figure class="code" data-lang="bash">/);
});

test('Mermaid source becomes a diagram the browser draws', () => {
  const doc = render('# T\n\n```mermaid\nflowchart LR\n    a --> b\n```\n');
  assert.match(doc.html, /<figure class="diagram" data-diagram="">/);
  assert.match(doc.html, /<pre class="diagram-source">flowchart LR\n {4}a --> b<\/pre>/);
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

test('standalone screenshots open the local full-size image under either base', () => {
  const file = 'labs/03-evpn-l2/eve-native.md';
  const screenshot = '![Seven nodes](images/eve-leaf3.png)';
  for (const base of ['/', '/evpn-fabric-lab/']) {
    const doc = renderMarkdown(file, `# Lab\n\n${screenshot}\n`, base);
    const src = `${base}source/labs/03-evpn-l2/images/eve-leaf3.png`;
    assert.ok(doc.html.includes(`href="${src}"`));
    assert.ok(doc.html.includes(`src="${src}"`));
    assert.match(doc.html, /alt="Seven nodes"/);
  }
  const linked = renderMarkdown(file, `# Lab\n\n[${screenshot}](eve-ng.md)\n`, '/');
  assert.equal(linked.html.match(/<a /g)?.length, 1);
  assert.match(linked.html, /href="\/labs\/03-evpn-l2\/eve-ng\/"/);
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
