import assert from 'node:assert/strict';
import { test } from 'node:test';
import { model } from '../src/lib/content.ts';
import { repoEntry, readRepoFile } from '../src/lib/repo.ts';
import { INITIAL, isPressed, next, stateKey, type ReplayAction, type ReplayState } from '../src/lib/replay-state.ts';
import { leaf1Snapshot, moments, replays, type Moment } from '../src/lib/replay.ts';

const at = (key: string): Moment => {
  const found = moments().find((s) => s.key === key);
  assert.ok(found, `no moment for ${key}`);
  return found.moment;
};
const row = (m: Moment, what: string, mark?: string) => {
  const found = m.rows.find((r) => r.what === what && (!mark || r.mark === mark));
  assert.ok(found, `no ${mark ?? ''} ${what} row in "${m.title}"`);
  return found;
};

function section(file: string, heading: string): string {
  const text = readRepoFile(file);
  const start = text.search(new RegExp(`^(#{2,3}) ${heading}$`, 'm'));
  assert.ok(start >= 0, `${file} has no "${heading}" heading`);
  const level = text.slice(start).indexOf(' ');
  const rest = text.slice(text.indexOf('\n', start) + 1);
  const end = rest.search(new RegExp(`^#{2,${level}} `, 'm'));
  return end < 0 ? rest : rest.slice(0, end);
}

test('the default control changes the first state and every control is one click away', () => {
  assert.equal(stateKey(INITIAL), 'host-before');
  const added = next(INITIAL, { type: 'add', replay: 'host' });
  assert.equal(stateKey(added), 'host-active');
  assert.ok(isPressed(added, 'host'));
  assert.ok(!isPressed(INITIAL, 'host'));

  const left = next(added, { type: 'leave' });
  assert.equal(stateKey(left), 'host-removed');
  assert.equal(next(left, { type: 'leave' }), left);
  assert.ok(!isPressed(left, 'host'));
  assert.deepEqual(next(left, { type: 'add', replay: 'host' }), added);

  assert.equal(stateKey(next(left, { type: 'add', replay: 'vtep' })), 'vtep-active');
  assert.equal(stateKey(next(added, { type: 'add', replay: 'prefix' })), 'prefix-active');
  assert.equal(next(INITIAL, { type: 'leave' }), INITIAL);
  assert.equal(next(next(left, { type: 'add', replay: 'prefix' }), { type: 'reset' }), INITIAL);
});

test('every reachable state shows exactly one recorded moment', () => {
  const actions: ReplayAction[] = [
    ...replays().map((r) => ({ type: 'add', replay: r.id }) as const),
    { type: 'leave' },
    { type: 'reset' },
  ];
  const seen = new Set([stateKey(INITIAL)]);
  const queue: ReplayState[] = [INITIAL];
  while (queue.length) {
    const state = queue.shift()!;
    for (const action of actions) {
      const to = next(state, action);
      if (!seen.has(stateKey(to))) {
        seen.add(stateKey(to));
        queue.push(to);
      }
    }
  }
  const keys = moments().map((s) => s.key);
  assert.deepEqual([...seen].sort(), [...keys].sort());
  assert.equal(new Set(keys).size, keys.length);
});

test('adding the host attaches the VPCS and adds one MAC route without touching the flood list', () => {
  const before = at('host-before');
  const added = at('host-active');
  const left = at('host-removed');
  assert.deepEqual(before.scene.focus, { node: 'vpcs', look: 'ghost', tag: 'detached' });
  assert.equal(added.scene.focus.look, 'new');
  assert.equal(added.scene.flow?.route, 'leaf2');
  assert.equal(before.scene.flow, undefined);

  assert.equal(row(added, 'Type 2', 'added').value, '[2]:[0]:[48]:[00:50:79:66:68:01]');
  assert.match(row(added, 'Type 2').detail!, /RD 10\.255\.0\.12:10010 · 2 paths · next hop 10\.254\.0\.12/);
  assert.equal(row(added, 'vx0 entry', 'added').value, '00:50:79:66:68:01 dst 10.254.0.12');
  assert.deepEqual([before, added, left].map((m) => row(m, 'Flood list').value), ['10.254.0.12', '10.254.0.12', '10.254.0.12']);
  assert.equal(row(added, 'Flood list').mark, 'kept');
  assert.equal(row(added, 'Type 3').mark, 'kept');
  assert.equal(row(added, 'hosta to VPCS').value, '5/5 echo replies');
  assert.equal(row(added, 'hosta to VPCS').detail, 'leaf2 eth4 10 frames · eth1 10 in VNI 10010 · eth2 none');

  assert.equal(row(left, 'Type 2').mark, 'removed');
  assert.equal(row(left, 'vx0 entry').mark, 'removed');
  assert.equal(left.scene.flow, undefined);
});

test('leaf3 joins and leaves with flood destinations 1, 2, 1 and no new host', () => {
  const [before, joined, left] = (['before', 'joined', 'left'] as const).map(leaf1Snapshot);
  assert.deepEqual([before, joined, left].map((s) => s.flood), [['10.254.0.12'], ['10.254.0.12', '10.254.0.14'], ['10.254.0.12']]);
  assert.deepEqual([before, joined, left].map((s) => [s.prefixes, s.paths]), [[4, 6], [5, 8], [4, 6]]);
  const leaf3 = joined.type3.find((t) => t.vtep === '10.254.0.14')!;
  assert.deepEqual(leaf3.via, ['spine1', 'spine2']);
  assert.deepEqual(leaf3.localPref, [175, 175]);
  assert.ok(!before.type3.some((t) => t.vtep === '10.254.0.14'));
  assert.ok(!left.type3.some((t) => t.vtep === '10.254.0.14'));
  for (const s of [before, joined, left]) assert.deepEqual(s.type2, ['02:00:00:00:10:11', '02:00:00:00:10:12']);

  const up = at('vtep-active');
  const down = at('vtep-removed');
  assert.equal(row(up, 'Type 3', 'added').value, '[3]:[0]:[32]:[10.254.0.14]');
  assert.deepEqual([row(up, 'Flood list').was, row(up, 'Flood list').value], ['10.254.0.12', '10.254.0.12, 10.254.0.14']);
  assert.deepEqual([row(down, 'Flood list').was, row(down, 'Flood list').value], ['10.254.0.12, 10.254.0.14', '10.254.0.12']);
  assert.equal(row(down, 'Type 3').mark, 'removed');
  assert.match(down.status, /Leaf3 left VNI 10010 and withdrew its Type 3 route/);
  assert.equal(row(up, 'Type 2').mark, 'kept');
  assert.equal(row(up, 'ARP from hosta').value, '3 broadcasts, 3 replies');
  assert.match(row(up, 'ARP from hosta').detail!, /^leaf3 eth2 got 3 copies from 10\.254\.0\.11/);
  assert.deepEqual([up.scene.focus.tag, down.scene.focus.tag], ['vx0 up', 'vx0 down']);
});

test('ce1 offers two prefixes and leaf1 gets one Type 5 route', () => {
  const advertised = at('prefix-active');
  const stopped = at('prefix-removed');
  assert.equal(row(advertised, 'From ce1', 'accepted').value, '203.0.113.0/24');
  assert.equal(row(advertised, 'From ce1', 'blocked').value, '198.51.100.0/24');
  assert.equal(advertised.rows.filter((r) => r.what === 'Type 5').length, 1);
  assert.match(row(advertised, 'Type 5').detail!, /RD 10\.255\.0\.13:50001 · 2 paths · next hop 10\.254\.0\.13$/);
  assert.equal(row(advertised, 'border1 eth3 = ce1 eth1').value, '6 frames, byte for byte');
  assert.match(row(advertised, 'border1 eth3 = ce1 eth1').detail!, /1,514 bytes each$/);
  assert.equal(row(stopped, 'Type 5').mark, 'removed');
  assert.deepEqual(stopped.scene.focus, { node: 'ce1', look: 'ghost', tag: 'stopped' });
  assert.equal(stopped.scene.edgeLink, 'down');
});

test('each replay draws only its own lab', () => {
  const [host, vtep, prefix] = replays();
  assert.deepEqual([host.id, vtep.id, prefix.id], ['host', 'vtep', 'prefix']);
  assert.ok(!host.nodes.some((n) => ['leaf3', 'border1', 'ce1'].includes(n)));
  assert.ok(!vtep.nodes.some((n) => ['vpcs', 'border1', 'ce1'].includes(n)));
  assert.ok(!prefix.nodes.some((n) => ['vpcs', 'leaf3'].includes(n)));
  assert.deepEqual([host.eve, prefix.eve], [['vpcs'], ['ce1']]);
  assert.deepEqual(vtep.eve, vtep.nodes);
  assert.equal(vtep.edge, undefined);
});

test('the cited runs and figures appear in their records', () => {
  const [host, vtep, prefix] = replays();
  const hybrid = section('docs/integration-results.md', 'Lab 03 EVE-NG hybrid run');
  for (const fact of [`Run \`${host.run}\``, `revision \`${host.revision}\``, 'from 4 to 5 prefixes and from 6 to 8 paths', 'RD `10.255.0.12:10010`', 'Post-detach checks 11/11', 'PASS, 14/14 checks']) {
    assert.ok(hybrid.includes(fact), fact);
  }
  const native = section('docs/integration-results.md', `Manual runs at ${vtep.revision}`);
  assert.ok(native.includes('3 broadcasts and received 3 replies'));
  assert.ok(section('tests/fixtures/README.md', 'Lab 03 EVE VPCS attachment').includes(`the \`p3-reimport\` phase`));
  const ce = section('docs/integration-results.md', 'Lab 04 external CE in EVE-NG');
  for (const fact of [`at \`${prefix.revision}\` as \`${prefix.run}\``, 'RD `10.255.0.13:50001`', 'next hop was `10.254.0.13`', '107/107', 'The rejected ping got 0/3', 'Only the approved /24 came back']) {
    assert.ok(ce.includes(fact), fact);
  }
});

test('every guide, record and capture link resolves', () => {
  const m = model('/');
  for (const { replay, moment } of moments()) {
    for (const source of [moment.guide, replay.record, ...moment.files]) {
      if (source.file.endsWith('.md')) assert.doesNotThrow(() => m.link(source.file, source.anchor), `${source.file}#${source.anchor}`);
      else assert.equal(repoEntry(source.file), 'file', source.file);
    }
  }
});
