import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LABS } from '../src/lib/catalog.ts';
import { model } from '../src/lib/content.ts';
import { lab01Run } from '../src/lib/fabric.ts';
import { searchIndex } from '../src/lib/search.ts';

test('the catalog, the CLI selections and every anchor match the repository', () => {
  const m = model('/');
  assert.equal(m.labs.length, 10);
  assert.deepEqual(
    m.labs.map((l) => l.number),
    ['00', '01', '02', '03', '04', '05', '06', '07', '08', '09'],
  );
  const selections = m.labs.flatMap((l) => l.runs);
  assert.equal(selections.length, 13);
  assert.equal(selections.reduce((n, r) => n + r.scenarios.length, 0), 37);
  assert.equal(selections.find((r) => r.lab === '00-compatibility')!.scenarios.length, 4);
  assert.deepEqual(selections.filter((r) => !r.scenarios.length).map((r) => r.lab), ['04-irb-stretched', '05-multi-tenancy-stretched']);
  assert.ok(m.labs.find((l) => l.id === '06-evpn-multihoming')!.supporting.some((s) => s.file.endsWith('assisted-measurements.md')));
});

test('the Lab 01 figure follows the recorded uplink cut', () => {
  const r = lab01Run();
  const [before, down, repair] = r.windows;
  assert.deepEqual(before.nextHops.map((l) => l.spineIp), ['10.0.0.0', '10.0.0.2']);
  assert.deepEqual(down.nextHops.map((l) => l.spineIp), ['10.0.0.0']);
  assert.deepEqual(repair.nextHops.map((l) => l.spineIp), ['10.0.0.0', '10.0.0.2']);
  const hops = (w: typeof before) => w.ping && [w.ping.uplink, w.ping.downlink].map((l) => `${l.spine}-${l.leaf}`);
  assert.deepEqual(hops(before), ['spine2-leaf1', 'spine2-leaf2']);
  assert.deepEqual(hops(down), ['spine1-leaf1', 'spine1-leaf2']);
  assert.equal(repair.ping, null);
  assert.equal(down.cut?.leafIf, 'eth2');
  assert.deepEqual([before, down, repair].map((w) => `${w.replies}/${w.sent}`), ['40/40', '21/21', '86/98']);
  assert.equal(repair.lost, 12);
});

test('search finds every lab, scenario and concept', () => {
  const m = model('/');
  const index = searchIndex(m);
  for (const lab of LABS) assert.ok(index.some((e) => e.u === `/labs/${lab.id}/`), lab.id);
  for (const name of ['mtu-too-small', 'df-preference', 'backend-link-down']) assert.ok(index.some((e) => e.t === name), name);
  for (const c of m.concepts) assert.ok(index.some((e) => e.u === c.route), c.id);
});

test('the EVE-NG chooser leads to all three lab guides and can be found under a project path', () => {
  const m = model('/evpn-fabric-lab/');
  const chooser = m.docs.get('docs/eve-ng.md')!;
  const index = searchIndex(m);
  assert.ok(index.some((entry) => entry.u === '/evpn-fabric-lab/reference/eve-ng/'));
  for (const [file, anchor] of [
    ['labs/03-evpn-l2/eve-ng.md', 'replay-the-vpcs-capture-offline'],
    ['labs/03-evpn-l2/eve-native.md', 'replay-the-vtep-change-offline'],
    ['labs/04-symmetric-irb/eve-ng.md', 'replay-the-handoff-offline'],
  ]) {
    assert.ok(chooser.links.some((link) => link.kind === 'page' && link.file === file && link.anchor === anchor), file);
  }
});
