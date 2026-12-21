import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCode, checkLinks, checkPrivate, type Built } from '../src/lib/verify.ts';

const GITHUB = 'https://github.com/restack/evpn-fabric-lab';

function site(pages: Record<string, string>, base = '/sub/', extra: Partial<Built> = {}): Built {
  return {
    base,
    htmlByRoute: new Map(Object.entries(pages)),
    distPaths: new Set(['/_astro/a.css', '/favicon.svg']),
    styles: new Map(),
    tracked: (p) => p === 'README.md',
    github: GITHUB,
    ...extra,
  };
}

test('a clean site has no link problems', () => {
  const s = site({
    '/': '<a href="/sub/labs/#top">x</a><link href="/sub/_astro/a.css"><a href="#here">y</a><p id="here"></p>',
    '/labs/': '<h1 id="top"></h1>',
  });
  assert.deepEqual(checkLinks(s), []);
});

test('missing pages, anchors and files are reported', () => {
  const s = site({ '/': '<a href="/sub/nope/">a</a><a href="/sub/#gone">b</a><img src="/sub/x.png"><a href="#none">c</a>' });
  assert.deepEqual(checkLinks(s), [
    '/: /sub/nope/ has no page',
    '/: /sub/#gone has no #gone',
    '/: /sub/x.png is not a built file',
    '/: #none is not on the page',
  ]);
});

test('links that ignore the base path or are relative are reported', () => {
  const s = site({ '/': '<a href="/labs/">a</a><a href="labs/">b</a>' });
  assert.deepEqual(checkLinks(s), ['/: /labs/ is outside the base path /sub/', '/: relative URL labs/ breaks under another base path']);
});

test('a source link must name a committed file', () => {
  const s = site({ '/': `<a href="${GITHUB}/blob/main/README.md#x">a</a><a href="${GITHUB}/blob/main/gone.py">b</a>` });
  assert.deepEqual(checkLinks(s), [`/: ${GITHUB}/blob/main/gone.py names an uncommitted file`]);
});

test('CSS asset URLs must carry the base path', () => {
  const s = site({}, '/sub/', { styles: new Map([['/_astro/a.css', '@font-face{src:url(/_astro/f.woff2)}']]) });
  assert.deepEqual(checkLinks(s), ['/_astro/a.css: /_astro/f.woff2 is outside the base path /sub/']);
});

test('code on the page must equal the source fences', () => {
  const html = '<figure class="code" data-lang="bash"><pre><code>make up &#x26;&#x26; make verify</code></pre></figure>';
  assert.deepEqual(checkCode('/x/', html, [{ lang: 'bash', value: 'make up && make verify' }]), []);
  assert.deepEqual(checkCode('/x/', html, [{ lang: 'bash', value: 'make up' }]), ['/x/: code block 1 differs from the source']);
  assert.deepEqual(checkCode('/x/', html, []), ['/x/: shows 1 code blocks, the source has 0']);
  const curated = '<figure class="code" data-lang="bash" data-curated><pre><code>git clone x</code></pre></figure>';
  assert.deepEqual(checkCode('/x/', curated, []), []);
});

test('a final newline in the source must reach the page', () => {
  const html = (text: string) => `<figure class="code" data-lang="text"><pre><code>${text}</code></pre></figure>`;
  const source = [{ lang: 'text', value: 'loss, time 412ms\n' }];
  assert.deepEqual(checkCode('/x/', html('loss, time 412ms\n'), source), []);
  assert.deepEqual(checkCode('/x/', html('loss, time 412ms'), source), ['/x/: code block 1 differs from the source']);
  assert.deepEqual(checkCode('/x/', html('loss, time 412ms\n\n'), source), ['/x/: code block 1 differs from the source']);
});

test('private strings are found regardless of case', () => {
  assert.deepEqual(checkPrivate('a.html', 'built in /Home/Someone/x', ['/home/someone']), ['a.html: contains "/home/someone"']);
});
