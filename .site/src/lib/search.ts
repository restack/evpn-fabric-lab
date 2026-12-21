import { type Lab } from './catalog.ts';
import { MAKE_TARGETS, type Model } from './content.ts';
import type { RenderedDoc } from './markdown.ts';
import { START_SECTIONS } from './routes.ts';

export interface Entry {
  t: string;
  u: string;
  s: string;
  p?: string;
  x?: string;
}

export function labLabel(lab: Pick<Lab, 'number'>): string {
  return lab.number === '00' ? 'Phase 0' : `Lab ${lab.number}`;
}

// "Lab 01 · Keep a VTEP loopback reachable" reads as "Keep a VTEP loopback reachable" under a Lab 01 label.
export function pageTitle(title: string): string {
  return title.replace(/^(Lab \d+|Phase 0)\s*[·.]\s*/, '');
}

export function searchIndex(m: Model): Entry[] {
  const out: Entry[] = [];
  const headings = (doc: RenderedDoc, route: string, s: string, p: string) => {
    for (const h of doc.headings) out.push({ t: h.text, u: `${m.href(route)}#${h.id}`, s, p });
  };

  out.push({ t: 'Start here', u: m.href('/start/'), s: 'Start', x: 'Replay recordings offline, prepare a live host, run one lab and tear it down.' });
  for (const id of START_SECTIONS) {
    const section = m.readme.sections.find((s) => s.id === id)!;
    out.push({ t: section.title, u: `${m.href('/start/')}#${id}`, s: 'Start', p: 'Start here' });
  }
  for (const [target, what] of Object.entries(MAKE_TARGETS)) {
    out.push({ t: `make ${target}`, u: `${m.href('/start/')}#make-targets`, s: 'Start', p: 'Make targets', x: what });
  }

  for (const lab of m.labs) {
    const s = labLabel(lab);
    const title = pageTitle(lab.doc.title);
    out.push({ t: title, u: m.href(lab.route), s, x: lab.question });
    for (const run of lab.runs) {
      for (const scenario of run.scenarios) {
        out.push({ t: scenario, u: `${m.href(lab.route)}#run`, s, p: title, x: `make fault SCENARIO=${scenario} with LAB=${run.lab}` });
      }
    }
    headings(lab.doc, lab.route, s, title);
    for (const doc of lab.supporting) {
      out.push({ t: doc.title, u: m.href(doc.route), s, x: m.docs.get(doc.file)!.intro });
      headings(m.docs.get(doc.file)!, doc.route, s, doc.title);
    }
  }
  for (const c of m.concepts) {
    out.push({ t: c.doc.title, u: m.href(c.route), s: 'Concept', x: c.doc.intro });
    headings(c.doc, c.route, 'Concept', c.short);
  }
  for (const group of m.reference) {
    for (const d of group.docs) {
      out.push({ t: d.doc.title, u: m.href(d.route), s: 'Reference', x: d.blurb });
      headings(d.doc, d.route, 'Reference', d.doc.title);
    }
  }
  return out;
}
