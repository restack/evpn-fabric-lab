import { readFileSync } from 'node:fs';
import path from 'node:path';
import { parse } from 'yaml';
import { readRepoFile, repoRoot } from './repo.ts';
import { stateKey, type Phase, type ReplayId } from './replay-state.ts';

export type Mark = 'before' | 'added' | 'removed' | 'changed' | 'kept' | 'accepted' | 'blocked' | 'seen';
export type Layer = 'FRR' | 'Linux' | 'Wire';

export interface Row {
  layer: Layer;
  mark: Mark;
  what: string;
  value: string;
  was?: string;
  detail?: string;
}

export interface Source {
  label: string;
  file: string;
  anchor?: string;
}

export type NodeName = 'spine1' | 'spine2' | 'leaf1' | 'leaf2' | 'leaf3' | 'border1' | 'hosta' | 'hostb' | 'vpcs' | 'ce1';

export interface Scene {
  focus: { node: NodeName; look: 'new' | 'down' | 'ghost'; tag: string };
  edgeLink?: 'up' | 'down';
  flow?: { route: NodeName; tunnels: NodeName[]; toEdge: boolean };
}

export interface Moment {
  title: string;
  status: string;
  check: string;
  rows: Row[];
  scene: Scene;
  guide: Source;
  files: Source[];
}

export interface Replay {
  id: ReplayId;
  add: string;
  leave: string;
  lab: string;
  where: string;
  run?: string;
  trial?: string;
  revision: string;
  date: string;
  record: Source;
  nodes: NodeName[];
  eve: NodeName[];
  edge?: { node: NodeName; label: string; sub: string; port: string; peer: NodeName };
  moments: { before?: Moment; active: Moment; removed: Moment };
}

const EVE = 'tests/fixtures/eve';
const RECORD = 'docs/integration-results.md';
const ALL_ZERO = '00:00:00:00:00:00';
const FABRIC: NodeName[] = ['spine1', 'spine2', 'leaf1', 'leaf2', 'hosta', 'hostb'];

function must<T>(value: T | null | undefined | false, what: string): T {
  if (value === null || value === undefined || value === false) throw new Error(`replay: ${what}`);
  return value;
}

// The frames of a classic pcap file, without their record headers.
function pcapFrames(file: string): Buffer[] {
  const data = readFileSync(path.join(repoRoot, file));
  must(data.length >= 24, `${file} has an incomplete pcap header`);
  const magic = data.readUInt32LE(0);
  const little = magic === 0xa1b2c3d4 || magic === 0xa1b23c4d;
  must(little || magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1, `${file} is not a classic pcap`);
  const frames: Buffer[] = [];
  for (let at = 24; at < data.length; ) {
    must(at + 16 <= data.length, `${file} has an incomplete packet header`);
    const length = little ? data.readUInt32LE(at + 8) : data.readUInt32BE(at + 8);
    must(length > 0 && at + 16 + length <= data.length, `${file} has an empty or incomplete packet`);
    frames.push(data.subarray(at + 16, at + 16 + length));
    at += 16 + length;
  }
  return frames;
}

interface EvpnRoute {
  prefix: string;
  routeType: number;
  mac?: string;
  ip?: string;
  paths: { nexthops: { ip: string }[]; peer?: { hostname?: string }; locPrf?: number }[][];
}

interface FdbRow {
  mac: string;
  ifname: string;
  dst?: string;
}

export interface Leaf1Snapshot {
  prefixes: number;
  paths: number;
  flood: string[];
  type2: string[];
  type3: { vtep: string; prefix: string; rd: string; via: string[]; localPref: number[] }[];
  hostRows: string[];
}

export function leaf1Snapshot(phase: 'before' | 'joined' | 'left'): Leaf1Snapshot {
  const table = JSON.parse(readRepoFile(`${EVE}/leaf3/${phase}/leaf1.evpn-routes.json`)) as Record<string, unknown>;
  const fdb = JSON.parse(readRepoFile(`${EVE}/leaf3/${phase}/leaf1.fdb.json`)) as FdbRow[];
  const routes = Object.entries(table).flatMap(([rd, entries]) =>
    entries && typeof entries === 'object'
      ? Object.values(entries)
          .filter((r): r is EvpnRoute => !!r && typeof r === 'object' && 'routeType' in r)
          .map((route) => ({ rd, route }))
      : [],
  );
  const type2 = routes.filter((r) => r.route.routeType === 2).map((r) => must(r.route.mac, `${r.route.prefix} has no MAC`));
  return {
    prefixes: table.numPrefix as number,
    paths: table.numPaths as number,
    flood: fdb.filter((r) => r.mac === ALL_ZERO && r.ifname === 'vx0').map((r) => must(r.dst, 'an all-zero row has no dst')),
    type2: type2.sort(),
    type3: routes
      .filter((r) => r.route.routeType === 3)
      .map(({ rd, route }) => {
        const best = route.paths.map((p) => p[0]);
        return {
          vtep: must(route.ip, `${route.prefix} has no IP`),
          prefix: route.prefix,
          rd,
          via: best.map((p) => p.peer?.hostname ?? 'local'),
          localPref: best.flatMap((p) => (p.locPrf === undefined ? [] : [p.locPrf])),
        };
      }),
    hostRows: fdb.filter((r) => type2.includes(r.mac)).map((r) => JSON.stringify(r)),
  };
}

interface Inventory {
  segment: { vni: number };
  irb: { vrf: { l3vni: number } };
  nodes: Record<string, { vtep?: string }>;
  reserved: { nodes: Record<string, { vtep?: string; asn?: number }> };
}

const inventory = parse(readRepoFile('inventory/fabric.yaml')) as Inventory;

export function vteps(): Record<string, string> {
  const all = { ...inventory.nodes, ...inventory.reserved.nodes };
  return Object.fromEntries(Object.entries(all).flatMap(([name, n]) => (n.vtep ? [[name, n.vtep]] : [])));
}

const counted = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const tableSize = (s: Leaf1Snapshot) => `${counted(s.prefixes, 'prefix', 'prefixes')}, ${counted(s.paths, 'path')}`;

function hostReplay(): Replay {
  const mac = '00:50:79:66:68:01';
  const v = vteps();
  const vni = inventory.segment.vni;
  const [eth4, eth1, eth2] = ['eth4', 'eth1', 'eth2'].map((port) => pcapFrames(`${EVE}/${port}.pcap`));
  const ping = must(readRepoFile(`${EVE}/hosta-ping.txt`).match(/(\d+) packets transmitted, (\d+) received/), 'no ping summary for hosta');
  const guide = 'labs/03-evpn-l2/eve-ng.md';
  return {
    id: 'host',
    add: 'Add a Host',
    leave: 'Detach the Host',
    lab: 'Lab 03 hybrid',
    where: 'Containerlab runs the fabric. One VPCS runs in EVE-NG behind leaf2 eth4.',
    run: 'e71797915111',
    revision: '4cbbec5',
    date: '2026-12-22',
    record: { label: 'Run record', file: RECORD, anchor: 'lab-03-eve-ng-hybrid-run' },
    nodes: [...FABRIC, 'vpcs'],
    eve: ['vpcs'],
    edge: { node: 'vpcs', label: 'VPCS', sub: mac, port: 'eth4', peer: 'leaf2' },
    moments: {
      before: {
        title: 'Before the VPCS joins',
        status: `Leaf1 holds 4 EVPN prefixes and floods VNI ${vni} to one remote VTEP, ${v.leaf2}.`,
        check: 'make verify passed 86/86',
        rows: [
          { layer: 'FRR', mark: 'before', what: 'EVPN table', value: '4 prefixes, 6 paths' },
          { layer: 'FRR', mark: 'before', what: 'Remote Type 3', value: `leaf2, ${v.leaf2}`, detail: 'one path from each spine' },
          { layer: 'Linux', mark: 'before', what: 'Flood list', value: v.leaf2 },
        ],
        scene: { focus: { node: 'vpcs', look: 'ghost', tag: 'not attached' } },
        guide: { label: 'Walkthrough', file: guide, anchor: 'attach-and-check' },
        files: [],
      },
      active: {
        title: 'VPCS attached behind leaf2',
        status: `Leaf1 learned the VPCS MAC as one MAC-only Type 2 route and put it on vx0 toward ${v.leaf2}. Type 3 routes and the flood list stayed the same.`,
        check: 'make eve-check passed 14/14',
        rows: [
          { layer: 'FRR', mark: 'added', what: 'Type 2', value: `[2]:[0]:[48]:[${mac}]`, detail: `RD 10.255.0.12:10010 · 2 paths · next hop ${v.leaf2}` },
          { layer: 'FRR', mark: 'changed', what: 'EVPN table', was: '4 prefixes, 6 paths', value: '5 prefixes, 8 paths' },
          { layer: 'FRR', mark: 'kept', what: 'Type 3', value: 'unchanged on both leaves' },
          { layer: 'Linux', mark: 'added', what: 'vx0 entry', value: `${mac} dst ${v.leaf2}`, detail: 'plus a br0 row in VLAN 10' },
          { layer: 'Linux', mark: 'kept', what: 'Flood list', value: v.leaf2 },
          {
            layer: 'Wire',
            mark: 'seen',
            what: 'hosta to VPCS',
            value: `${ping[2]}/${ping[1]} echo replies`,
            detail: `leaf2 eth4 ${eth4.length} frames · eth1 ${eth1.length} in VNI ${vni} · eth2 ${eth2.length || 'none'}`,
          },
        ],
        scene: { focus: { node: 'vpcs', look: 'new', tag: 'attached' }, edgeLink: 'up', flow: { route: 'leaf2', tunnels: ['leaf2'], toEdge: true } },
        guide: { label: 'Replay offline', file: guide, anchor: 'replay-the-vpcs-capture-offline' },
        files: [
          { label: 'leaf2 eth1', file: `${EVE}/eth1.pcap` },
          { label: 'leaf2 eth4', file: `${EVE}/eth4.pcap` },
          { label: 'VPCS tap', file: `${EVE}/vpcs-tap.pcap` },
        ],
      },
      removed: {
        title: 'VPCS stopped and detached',
        status: 'The VPCS stopped and leaf2 eth4 was removed. Leaf1 has no Type 2 route and no vx0 entry for its MAC.',
        check: 'make eve-detach passed 11/11, then make verify 86/86',
        rows: [
          { layer: 'FRR', mark: 'removed', what: 'Type 2', value: `[2]:[0]:[48]:[${mac}]` },
          { layer: 'FRR', mark: 'kept', what: 'Type 3', value: 'as in the baseline' },
          { layer: 'Linux', mark: 'removed', what: 'vx0 entry', value: mac },
          { layer: 'Linux', mark: 'kept', what: 'Flood list', value: v.leaf2 },
        ],
        scene: { focus: { node: 'vpcs', look: 'ghost', tag: 'detached' } },
        guide: { label: 'Walkthrough', file: guide, anchor: 'remove-the-mac-and-clean-up' },
        files: [],
      },
    },
  };
}

function vtepReplay(): Replay {
  const v = vteps();
  const vni = inventory.segment.vni;
  const [before, joined, left] = (['before', 'joined', 'left'] as const).map(leaf1Snapshot);
  const known = new Set(before.type3.map((t) => t.vtep));
  const added = joined.type3.filter((t) => !known.has(t.vtep));
  const leaf3 = must(added.length === 1 && added[0], `joining adds ${added.length} Type 3 routes`);
  must(leaf3.vtep === v.leaf3, `the new Type 3 route comes from ${leaf3.vtep}, which is not leaf3`);
  must(!left.type3.some((t) => t.vtep === leaf3.vtep), 'leaf3 keeps its Type 3 route after leaving');
  must([joined, left].every((s) => s.type2.join() === before.type2.join()), 'the Type 2 routes change');
  must([joined, left].every((s) => s.hostRows.join() === before.hostRows.join()), 'the host FDB rows change');

  const arping = readRepoFile(`${EVE}/leaf3/joined/arping.txt`);
  const sent = must(arping.match(/\((\d+) broadcast/), 'no arping summary');
  const replies = must(arping.match(/Received (\d+) response/), 'no arping replies');
  const ports = (['eth1', 'eth2'] as const).map((port) => ({ port, frames: pcapFrames(`${EVE}/leaf3/joined/leaf3-bcast-${port}.pcap`).length }));
  const busy = must(ports.filter((p) => p.frames).length === 1 && ports.find((p) => p.frames), 'the copies to leaf3 are not on one uplink');

  const files = (phase: 'joined' | 'left') => [
    { label: `leaf1 routes, ${phase}`, file: `${EVE}/leaf3/${phase}/leaf1.evpn-routes.json` },
    { label: `leaf1 FDB, ${phase}`, file: `${EVE}/leaf3/${phase}/leaf1.fdb.json` },
  ];
  const guide = { label: 'Replay offline', file: 'labs/03-evpn-l2/eve-native.md', anchor: 'replay-the-vtep-change-offline' };
  const check = 'Read by hand on leaf1 and leaf3. No repository verifier covers this trial.';
  const hostRoutes: Row = { layer: 'FRR', mark: 'kept', what: 'Type 2', value: 'hosta and hostb only', detail: before.type2.join(' · ') };
  return {
    id: 'vtep',
    add: 'Add a VTEP',
    leave: 'Remove the VTEP',
    lab: 'Lab 03 native',
    where: 'All seven nodes run as EVE-NG Docker nodes. Leaf3 has no host.',
    trial: 'manual trial, phase p3-reimport',
    revision: '4cbbec5',
    date: '2026-12-22',
    record: { label: 'Run record', file: RECORD, anchor: 'manual-runs-at-4cbbec5' },
    nodes: [...FABRIC, 'leaf3'],
    eve: [...FABRIC, 'leaf3'],
    moments: {
      active: {
        title: 'vx0 up on leaf3',
        status: `Leaf3 joined VNI ${vni} with no host behind it. Leaf1 learned one Type 3 route and a second flood destination. Its Type 2 routes stayed the same.`,
        check,
        rows: [
          {
            layer: 'FRR',
            mark: 'added',
            what: 'Type 3',
            value: leaf3.prefix,
            detail: `RD ${leaf3.rd} · ${counted(leaf3.via.length, 'path')} · local preference ${[...new Set(leaf3.localPref)].join(', ')}`,
          },
          { layer: 'FRR', mark: 'changed', what: 'EVPN table', was: tableSize(before), value: tableSize(joined) },
          hostRoutes,
          { layer: 'Linux', mark: 'changed', what: 'Flood list', was: before.flood.join(', '), value: joined.flood.join(', ') },
          { layer: 'Linux', mark: 'kept', what: 'Host MACs', value: `the same ${counted(before.hostRows.length, 'FDB row')}` },
          {
            layer: 'Wire',
            mark: 'seen',
            what: 'ARP from hosta',
            value: `${sent[1]} broadcasts, ${replies[1]} replies`,
            detail: `leaf3 ${busy.port} got ${busy.frames} copies from ${v.leaf1} in VNI ${vni}`,
          },
        ],
        scene: { focus: { node: 'leaf3', look: 'new', tag: 'vx0 up' }, flow: { route: 'leaf3', tunnels: ['leaf2', 'leaf3'], toEdge: false } },
        guide,
        files: [...files('joined'), { label: `leaf3 ${busy.port}`, file: `${EVE}/leaf3/joined/leaf3-bcast-${busy.port}.pcap` }],
      },
      removed: {
        title: 'vx0 down again',
        status: `Leaf3 left VNI ${vni}. Leaf1 withdrew its Type 3 route and floods to one remote VTEP again. The Type 2 routes stayed the same.`,
        check,
        rows: [
          { layer: 'FRR', mark: 'removed', what: 'Type 3', value: leaf3.prefix },
          { layer: 'FRR', mark: 'changed', what: 'EVPN table', was: tableSize(joined), value: tableSize(left) },
          hostRoutes,
          { layer: 'Linux', mark: 'changed', what: 'Flood list', was: joined.flood.join(', '), value: left.flood.join(', ') },
        ],
        scene: { focus: { node: 'leaf3', look: 'down', tag: 'vx0 down' } },
        guide,
        files: files('left'),
      },
    },
  };
}

function prefixReplay(): Replay {
  const v = vteps();
  const l3vni = inventory.irb.vrf.l3vni;
  const [border, ce] = ['border1-eth3', 'ce1-eth1'].map((port) => pcapFrames(`${EVE}/ce1/${port}.pcap`));
  must(border.length === ce.length && border.every((f, i) => f.equals(ce[i])), 'the border1 and ce1 captures differ');
  const sizes = [...new Set(border.map((f) => f.length))];
  must(sizes.length === 1, 'the handoff frames differ in size');
  const guide = 'labs/04-symmetric-irb/eve-ng.md';
  return {
    id: 'prefix',
    add: 'Advertise a Prefix',
    leave: 'Stop ce1',
    lab: 'Lab 04 external CE',
    where: 'Containerlab runs the fabric. ce1 runs in EVE-NG behind border1 eth3.',
    run: 'ce406f6aef',
    revision: '06f6aef',
    date: '2026-12-22',
    record: { label: 'Run record', file: RECORD, anchor: 'lab-04-external-ce-in-eve-ng' },
    nodes: [...FABRIC, 'border1', 'ce1'],
    eve: ['ce1'],
    edge: { node: 'ce1', label: 'ce1', sub: 'AS 65201', port: 'eth3', peer: 'border1' },
    moments: {
      active: {
        title: 'ce1 advertising two /24s',
        status: 'ce1 sent two prefixes to border1 over IPv4 eBGP. Border1 accepted 203.0.113.0/24 and blocked 198.51.100.0/24. Leaf1 got one Type 5 route with two reflector paths and one VTEP next hop.',
        check: 'make eve-ce-check passed 107/107, and router.py verify passed on EVE',
        rows: [
          { layer: 'FRR', mark: 'accepted', what: 'From ce1', value: '203.0.113.0/24', detail: 'AS 65201 to AS 65103' },
          { layer: 'FRR', mark: 'blocked', what: 'From ce1', value: '198.51.100.0/24', detail: 'kept out of the tenant' },
          { layer: 'FRR', mark: 'added', what: 'Type 5', value: '203.0.113.0/24', detail: `RD 10.255.0.13:50001 · 2 paths · next hop ${v.border1}` },
          { layer: 'Linux', mark: 'added', what: 'tenant-a route', value: '203.0.113.0/24', detail: 'on leaf1, leaf2 and border1' },
          { layer: 'Wire', mark: 'seen', what: 'Pings', value: '203.0.113.1 3/3 · 198.51.100.1 0/3', detail: `VNI ${l3vni} · the blocked ping never crossed a leaf1 uplink` },
          {
            layer: 'Wire',
            mark: 'seen',
            what: 'border1 eth3 = ce1 eth1',
            value: `${border.length} frames, byte for byte`,
            detail: `3 requests and 3 replies · ${sizes[0].toLocaleString('en-US')} bytes each`,
          },
        ],
        scene: { focus: { node: 'ce1', look: 'new', tag: 'running' }, edgeLink: 'up', flow: { route: 'border1', tunnels: ['border1'], toEdge: true } },
        guide: { label: 'Replay offline', file: guide, anchor: 'replay-the-handoff-offline' },
        files: [
          { label: 'border1 eth3', file: `${EVE}/ce1/border1-eth3.pcap` },
          { label: 'ce1 eth1', file: `${EVE}/ce1/ce1-eth1.pcap` },
        ],
      },
      removed: {
        title: 'ce1 stopped',
        status: 'Stopping ce1 ended its whole eBGP session. The Type 5 route and the tenant route for 203.0.113.0/24 disappeared on both access leaves and border1.',
        check: 'After a restart only 203.0.113.0/24 came back, and the fabric passed 107/107',
        rows: [
          { layer: 'FRR', mark: 'removed', what: 'eBGP session', value: 'ce1, AS 65201' },
          { layer: 'FRR', mark: 'removed', what: 'Type 5', value: '203.0.113.0/24', detail: 'gone on leaf1, leaf2 and border1' },
          { layer: 'Linux', mark: 'removed', what: 'tenant-a route', value: '203.0.113.0/24', detail: 'gone on the same three nodes' },
        ],
        scene: { focus: { node: 'ce1', look: 'ghost', tag: 'stopped' }, edgeLink: 'down' },
        guide: { label: 'Walkthrough', file: guide, anchor: 'stop-and-restart-ce1' },
        files: [],
      },
    },
  };
}

let cached: Replay[] | undefined;

export function replays(): Replay[] {
  cached ??= [hostReplay(), vtepReplay(), prefixReplay()];
  return cached;
}

export function moments(): { key: string; replay: Replay; phase: Phase; moment: Moment }[] {
  return replays().flatMap((replay) =>
    (['before', 'active', 'removed'] as const).flatMap((phase) => {
      const moment = replay.moments[phase];
      return moment ? [{ key: stateKey({ replay: replay.id, phase }), replay, phase, moment }] : [];
    }),
  );
}
