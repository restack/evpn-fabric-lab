import { parse } from 'yaml';
import { readRepoFile } from './repo.ts';

// The front-page figure: Lab 01's two spines and two leaves from the inventory, in the three windows of
// the uplink cut recorded in docs/clean-host.md. Both files are parsed at build time, so the figure
// cannot drift from them. A change to either that the parser no longer understands stops the build.

export interface Node {
  name: string;
  role: 'spine' | 'leaf';
  asn: number;
  routerId: string;
  vtep?: string;
}

export interface Link {
  id: string;
  spine: string;
  spineIf: string;
  spineIp: string;
  leaf: string;
  leafIf: string;
  leafIp: string;
}

export type WindowId = 'before' | 'down' | 'repair';

export interface Window {
  id: WindowId;
  label: string;
  nextHops: Link[];
  flow: Link[];
  down: Link | null;
  replies: number;
  sent: number;
  lost: number;
}

export interface Lab01Run {
  nodes: Node[];
  links: Link[];
  run: string;
  guest: string;
  captured: string;
  windows: Window[];
  bothNextHops: string;
  sustainedReply: string;
}

const SOURCE = 'docs/clean-host.md';

function ipv4(addr: string): number {
  return addr.split('.').reduce((n, part) => n * 256 + Number(part), 0);
}

function dotted(n: number): string {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');
}

function must<T>(value: T | null | undefined, what: string): T {
  if (value === null || value === undefined) throw new Error(`${SOURCE}: cannot find ${what} for the Lab 01 figure`);
  return value;
}

interface Inventory {
  nodes: Record<string, { role: string; asn: number; router_id: string; vtep?: string }>;
  links: { a: string; a_if: string; b: string; b_if: string; subnet?: string }[];
}

export function lab01Run(): Lab01Run {
  const inv = parse(readRepoFile('inventory/fabric.yaml')) as Inventory;
  const nodes: Node[] = Object.entries(inv.nodes)
    .filter(([, n]) => n.role === 'spine' || n.role === 'leaf')
    .map(([name, n]) => ({ name, role: n.role as Node['role'], asn: n.asn, routerId: n.router_id, vtep: n.vtep }));
  const role = (name: string) => inv.nodes[name]?.role;
  // scripts/render.py gives a /31's first address to the spine end and the second to the leaf end.
  const links: Link[] = inv.links
    .filter((l) => l.subnet && role(l.a) === 'spine' && role(l.b) === 'leaf')
    .map((l) => {
      const network = ipv4(l.subnet!.split('/')[0]);
      return { id: `${l.a}-${l.b}`, spine: l.a, spineIf: l.a_if, spineIp: dotted(network), leaf: l.b, leafIf: l.b_if, leafIp: dotted(network + 1) };
    });

  const text = readRepoFile(SOURCE);
  const section = must(text.match(/^## One uplink cut\n([\s\S]*?)(?=^## )/m), 'the "One uplink cut" section')[1];
  const [, run, guest] = must(section.match(/shows run `([a-z0-9]+)` on guest ([A-Z])/), 'the run ID');
  const [, captured] = must(section.match(/The captured ping used leaf1 `(eth\d+)`/), 'the captured interface');
  const [, cutNode, cutIf] = must(section.match(/took down the opposite end, (\w+) `(eth\d+)`/), 'the cut interface');
  const timing = must(
    section.match(new RegExp(`^\\| ${guest} \\| \`${run}\` \\| ([\\d.]+ s) \\| ([\\d.]+ s) \\|$`, 'm')),
    `the timing row for guest ${guest}`,
  );

  const uplinks = links.filter((l) => l.leaf === 'leaf1');
  const toLeaf2 = (spine: string) => must(links.find((l) => l.spine === spine && l.leaf === 'leaf2'), `the ${spine} link to leaf2`);
  const cut = must(links.find((l) => l.spine === cutNode && l.spineIf === cutIf), `link ${cutNode} ${cutIf}`);
  const first = must(uplinks.find((l) => l.leafIf === captured), `leaf1 ${captured}`);

  const rows: [WindowId, string][] = [
    ['before', 'Before the cut'],
    ['down', 'Link down'],
    ['repair', 'Repair'],
  ];
  const windows: Window[] = rows.map(([id, label]) => {
    const row = must(section.match(new RegExp(`^\\| ${label} \\| (.+?) \\| (\\d+)/(\\d+) \\| (\\d+) \\|$`, 'm')), `the "${label}" row`);
    const [, hopsCell, replies, sent, lost] = row;
    const addrs = [...hopsCell.matchAll(/`([\d.]+)`/g)].map((m) => m[1]);
    const nextHops = hopsCell.trim() === 'Both returned' ? uplinks : addrs.map((a) => must(uplinks.find((l) => l.spineIp === a), `next hop ${a}`));
    if (Number(replies) + Number(lost) !== Number(sent)) throw new Error(`${SOURCE}: the "${label}" counts do not add up`);
    // The capture names the path before the cut. During the cut only one next hop remains. During repair
    // the stream can change ports, and the run does not say which it used, so no path is drawn.
    const flowUplink = id === 'before' ? first : id === 'down' && nextHops.length === 1 ? nextHops[0] : null;
    return {
      id,
      label,
      nextHops,
      flow: flowUplink ? [flowUplink, toLeaf2(flowUplink.spine)] : [],
      down: id === 'down' ? cut : null,
      replies: Number(replies),
      sent: Number(sent),
      lost: Number(lost),
    };
  });
  if (windows[1].nextHops.some((l) => l === cut)) throw new Error(`${SOURCE}: the cut link is still a next hop`);

  return { nodes, links, run, guest, captured, windows, bothNextHops: timing[1], sustainedReply: timing[2] };
}
