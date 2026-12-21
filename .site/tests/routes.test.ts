import assert from 'node:assert/strict';
import { test } from 'node:test';
import { siteBase } from '../src/lib/base.ts';
import { LinkError, resolveLink, withBase } from '../src/lib/routes.ts';

const LAB01 = 'labs/01-l3-clos/README.md';
const blob = (p: string) => `https://github.com/restack/evpn-fabric-lab/blob/main/${p}`;

test('a link to another repository document becomes a site page with its anchor', () => {
  assert.deepEqual(resolveLink(LAB01, '../../docs/compatibility.md#how-recovery-is-measured'), {
    kind: 'page',
    route: '/reference/compatibility/',
    anchor: 'how-recovery-is-measured',
    file: 'docs/compatibility.md',
  });
  assert.equal((resolveLink(LAB01, '../02-static-vxlan/README.md') as { route: string }).route, '/labs/02-static-vxlan/');
  assert.equal((resolveLink('docs/clean-host.md', 'integration-results.md#ubuntu-vm-runs') as { route: string }).route, '/reference/integration-results/');
});

test('a link to a lab directory opens that lab', () => {
  assert.equal((resolveLink('labs/09-ai-datacenter-fabric/README.md', '../05-multi-tenancy/') as { route: string }).route, '/labs/05-multi-tenancy/');
  assert.equal((resolveLink('docs/concepts/ai-fabric.md', '../../labs/09-ai-datacenter-fabric/') as { route: string }).route, '/labs/09-ai-datacenter-fabric/');
});

test('README links land on the start page, the lab index or GitHub', () => {
  assert.deepEqual(resolveLink(LAB01, '../../README.md#prepare-the-host'), { kind: 'page', file: 'README.md', route: '/start/', anchor: 'prepare-the-host' });
  assert.deepEqual(resolveLink('docs/clean-host.md', '../README.md'), { kind: 'page', file: 'README.md', route: '/' });
  assert.deepEqual(resolveLink('README.md', '#choose-a-lab'), { kind: 'page', file: 'README.md', route: '/labs/' });
  assert.equal(resolveLink('README.md', '#license').kind, 'source');
});

test('other committed files link to their GitHub source', () => {
  assert.deepEqual(resolveLink(LAB01, '../../tests/fixtures/leaf1-ecmp.json'), {
    kind: 'source',
    url: blob('tests/fixtures/leaf1-ecmp.json'),
    file: 'tests/fixtures/leaf1-ecmp.json',
    anchor: undefined,
  });
  assert.equal((resolveLink('docs/concepts/kubernetes-integration.md', '../../tests/fixtures/kubernetes/remote/') as { url: string }).url, 'https://github.com/restack/evpn-fabric-lab/tree/main/tests/fixtures/kubernetes/remote');
  assert.equal((resolveLink('README.md', 'LICENSE') as { url: string }).url, blob('LICENSE'));
});

test('a link to a file that is not committed stops the build', () => {
  assert.throws(() => resolveLink(LAB01, '../../docs/missing.md'), LinkError);
  assert.throws(() => resolveLink(LAB01, '../../../outside.md'), LinkError);
});

test('external links pass through unchanged', () => {
  const url = 'https://docs.frrouting.org/en/stable-10.7/bgp.html#clicmd-maximum-paths-1-128';
  assert.deepEqual(resolveLink(LAB01, url), { kind: 'external', url });
});

test('SITE_BASE becomes one base path with a slash at each end', () => {
  for (const raw of [undefined, '', '/', '//']) assert.equal(siteBase(raw), '/');
  for (const raw of ['evpn-fabric-lab', '/evpn-fabric-lab', 'evpn-fabric-lab/', '//evpn-fabric-lab//']) assert.equal(siteBase(raw), '/evpn-fabric-lab/');
  assert.equal(siteBase('/docs/evpn/'), '/docs/evpn/');
});

test('routes take the base path', () => {
  assert.equal(withBase('/', '/labs/'), '/labs/');
  assert.equal(withBase('/evpn-fabric-lab/', '/labs/'), '/evpn-fabric-lab/labs/');
  assert.equal(withBase('/evpn-fabric-lab/', 'https://example.org/'), 'https://example.org/');
});
