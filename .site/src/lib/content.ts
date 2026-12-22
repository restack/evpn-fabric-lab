import { CONCEPTS, LABS, REFERENCE, labReadme, refDoc, type Lab, type Ref } from './catalog.ts';
import type { RenderedDoc } from './markdown.ts';
import { runnerScenarios } from './registry.ts';
import { README, START_SECTIONS, docRoute, renderedDocs, withBase } from './routes.ts';
import { siteDocs } from './site.ts';
import { listRepoFiles, readRepoFile } from './repo.ts';

export interface LabView extends Lab {
  route: string;
  doc: RenderedDoc;
  runs: { lab: string; label: string; scenarios: string[] }[];
  supporting: { file: string; route: string; title: string }[];
}

export interface ConceptView {
  id: string;
  short: string;
  file: string;
  route: string;
  doc: RenderedDoc;
  labs: LabView[];
}

export interface Model {
  base: string;
  readme: RenderedDoc;
  labs: LabView[];
  concepts: ConceptView[];
  reference: { title: string; docs: { file: string; route: string; blurb: string; doc: RenderedDoc }[] }[];
  docs: Map<string, RenderedDoc>;
  href: (route: string) => string;
  refHref: (lab: Lab, ref: Ref) => string;
  link: (file: string, anchor?: string) => string;
}

const cache = new Map<string, Model>();

export function model(base: string): Model {
  let m = cache.get(base);
  if (!m) {
    m = build(base);
    cache.set(base, m);
  }
  return m;
}

function build(base: string): Model {
  const { docs, readme } = siteDocs(base);
  const problems: string[] = [];
  const href = (route: string) => withBase(base, route);
  const docOf = (file: string) => (file === README ? readme : docs.get(file));

  const dirs = listRepoFiles(/^labs\/[^/]+\/README\.md$/).map((f) => f.split('/')[1]);
  const ids = LABS.map((l) => l.id);
  if (dirs.join() !== ids.join()) problems.push(`catalog labs [${ids}] differ from labs/ directories [${dirs}]`);

  const registry = runnerScenarios();
  const listed = LABS.flatMap((l) => l.selections.map((s) => s.lab));
  for (const name of registry.keys()) if (!listed.includes(name)) problems.push(`LAB=${name} from scripts/runtime.py has no catalog entry`);
  for (const name of listed) if (!registry.has(name)) problems.push(`catalog LAB=${name} is not in scripts/runtime.py`);

  const checkRef = (where: string, lab: Lab, ref: Ref) => {
    const file = refDoc(lab, ref);
    const doc = docOf(file);
    if (!doc) problems.push(`${where}: ${file} is not rendered`);
    else if (ref.anchor && !(file === README ? (START_SECTIONS as readonly string[]).includes(ref.anchor) : doc.ids.has(ref.anchor)))
      problems.push(`${where}: #${ref.anchor} is not a heading in ${file}`);
  };

  const conceptIds = CONCEPTS.map((c) => c.id as string);
  const conceptFiles = listRepoFiles(/^docs\/concepts\/[^/]+\.md$/).map((f) => f.slice('docs/concepts/'.length, -3));
  for (const f of conceptFiles) if (!conceptIds.includes(f)) problems.push(`docs/concepts/${f}.md is missing from CONCEPTS`);

  const labs: LabView[] = LABS.map((lab) => {
    if (!lab.id.startsWith(lab.number)) problems.push(`${lab.id}: number ${lab.number} does not match`);
    for (const note of lab.notes) checkRef(`${lab.id} note "${note.text.slice(0, 30)}"`, lab, note.at);
    if (lab.offline) checkRef(`${lab.id} offline`, lab, lab.offline.at);
    for (const need of lab.needs ?? []) checkRef(`${lab.id} needs`, lab, need.at);
    for (const c of lab.concepts) if (!conceptFiles.includes(c)) problems.push(`${lab.id}: concept ${c} has no file`);
    const doc = docs.get(labReadme(lab));
    const supporting = [...docs.keys()]
      .filter((f) => f.startsWith(`labs/${lab.id}/`) && f !== labReadme(lab))
      .map((file) => ({ file, route: docRoute(file)!.route, title: docs.get(file)!.title }));
    return {
      ...lab,
      route: docRoute(labReadme(lab))!.route,
      doc: doc!,
      runs: lab.selections.map((s) => ({ ...s, scenarios: registry.get(s.lab) ?? [] })),
      supporting,
    };
  });

  const concepts: ConceptView[] = CONCEPTS.map((c) => {
    const file = `docs/concepts/${c.id}.md`;
    return { ...c, file, route: docRoute(file)!.route, doc: docs.get(file)!, labs: labs.filter((l) => l.concepts.includes(c.id)) };
  });

  const referenceFiles = renderedDocs().filter((f) => docRoute(f)!.section === 'reference');
  const grouped = REFERENCE.flatMap((g) => g.docs.map((d) => d.file));
  for (const f of referenceFiles) if (grouped.filter((g) => g === f).length !== 1) problems.push(`${f} must appear once in REFERENCE`);
  for (const f of grouped) if (!referenceFiles.includes(f)) problems.push(`REFERENCE lists ${f}, which is not a reference page`);

  const targets = makeTargets();
  const described = Object.keys(MAKE_TARGETS);
  if (targets.join() !== described.join()) problems.push(`Makefile targets [${targets}] differ from MAKE_TARGETS [${described}]`);

  if (problems.length) throw new Error(`The site catalog does not match the repository:\n${problems.join('\n')}`);

  return {
    base,
    readme,
    labs,
    concepts,
    reference: REFERENCE.map((g) => ({
      title: g.title,
      docs: g.docs.map((d) => ({ ...d, route: docRoute(d.file)!.route, doc: docs.get(d.file)! })),
    })),
    docs,
    href,
    refHref: (lab, ref) => link(refDoc(lab, ref), ref.anchor),
    link,
  };

  function link(file: string, anchor?: string): string {
    const doc = docOf(file);
    if (!doc) throw new Error(`${file} is not rendered on the site`);
    const known = file === README ? (START_SECTIONS as readonly string[]).includes(anchor ?? '') : doc.ids.has(anchor ?? '');
    if (anchor && !known) throw new Error(`#${anchor} is not a heading on the page for ${file}`);
    return href(file === README ? '/start/' : docRoute(file)!.route) + (anchor ? `#${anchor}` : '');
  }
}

export const MAKE_TARGETS: Record<string, string> = {
  help: 'List the targets, every LAB name and each lab’s SCENARIO names.',
  'test-static': 'Run the offline unit suite. No Docker needed.',
  'test-integration': 'Deploy and test the labs on a prepared host.',
  'build-images': 'Build the pinned router and host images. LAB=06-evpn-multihoming adds the multihoming FRR build.',
  preflight: 'Check the host tools, deployment permission, kernel modules and kernel options that LAB needs.',
  render: 'Write the lab’s configuration from the inventory under build/$LAB/.',
  up: 'Deploy the lab and print its run ID.',
  verify: 'Run the checks and save the evidence under artifacts/<lab>/<run-id>/.',
  fault: 'Verify, inject SCENARIO, restore it and verify again.',
  collect: 'Snapshot every node while the lab is up.',
  down: 'Remove this run’s deployment. The evidence stays.',
  site: 'Build and check this website from the repository’s Markdown. Needs Node.js.',
  'eve-plan': 'With LAB=03-evpn-l2, write EVE-NG wiring tables and node files under build/eve/. EVE_PROFILE=base or leaf3. Edited files are never overwritten.',
  'eve-export': 'With LAB=03-evpn-l2, check the tracked EVE-NG export against the plan and write its import ZIP and setup TAR under build/eve/. EVE_PROFILE=base or leaf3.',
  'eve-attach': 'Connect leaf2 eth4 of the Lab 03 run RUN_ID to the isolated bridge br-efl, whose only port is EVE_NIC. Needs a passing make verify.',
  'eve-check': 'Check that the VPCS with EVE_MAC is learned behind leaf2 eth4 and answers hosta across the tunnel.',
  'eve-detach': 'Remove the recorded leaf2 eth4 link of RUN_ID and check that its MAC is withdrawn. Run make verify before more tests.',
  'eve-ce-plan': 'For LAB=04-irb-external, write the ce1 router setup for EVE-NG to build/eve/04-irb-external/ce1/.',
  'eve-ce-up': 'Deploy Lab 04 without a local CE and connect border1 eth3 to the isolated br-efl. Set RUN_ID and EVE_NIC.',
  'eve-ce-check': 'For the Lab 04 run RUN_ID, check the border policy, Type 5 routes and packets. Check the return route on EVE separately.',
};

export function makeTargets(): string[] {
  const phony = readRepoFile('Makefile').match(/^\.PHONY:(.*)$/m);
  if (!phony) throw new Error('Makefile has no .PHONY line');
  return phony[1].trim().split(/\s+/);
}

export function pinnedStack(): { name: string; version: string }[] {
  const env = readRepoFile('versions.env');
  const pin = (pattern: RegExp, name: string) => {
    const m = env.match(pattern);
    if (!m) throw new Error(`versions.env: no pin for ${name}`);
    return { name, version: m[1] };
  };
  return [
    pin(/^FRR_BASE=[^:]+:([\d.]+)@/m, 'FRR'),
    pin(/^CONTAINERLAB_VERSION=([\d.]+)$/m, 'Containerlab'),
    pin(/^KIND_NODE=[^:]+:v([\d.]+)@/m, 'Kubernetes'),
    pin(/^CILIUM_VERSION=([\d.]+)$/m, 'Cilium'),
  ];
}
