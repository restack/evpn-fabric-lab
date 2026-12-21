// Topic search over page titles, section headings and lab questions. The index loads on first open.
interface Entry {
  t: string;
  u: string;
  s: string;
  p?: string;
  x?: string;
}

const dialog = document.querySelector<HTMLDialogElement>('[data-search]');
const input = dialog?.querySelector<HTMLInputElement>('input');
const list = dialog?.querySelector<HTMLOListElement>('[data-results]');
const status = dialog?.querySelector<HTMLElement>('[role="status"]');
const HINT = 'Type a term such as VNI, Type 5, MTU or a lab number.';

let index: Promise<Entry[]> | undefined;

function escape(s: string): string {
  return s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);
}

function highlight(text: string, tokens: string[]): string {
  let html = escape(text);
  for (const token of tokens) {
    const safe = escape(token).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    html = html.replace(new RegExp(`(${safe})(?![^<]*>)`, 'gi'), '<mark>$1</mark>');
  }
  return html;
}

export function rank(entries: Entry[], query: string): Entry[] {
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!tokens.length) return [];
  const scored: { e: Entry; score: number; i: number }[] = [];
  entries.forEach((e, i) => {
    const title = e.t.toLowerCase();
    const context = `${e.s} ${e.p ?? ''}`.toLowerCase();
    const extra = (e.x ?? '').toLowerCase();
    let score = 0;
    for (const token of tokens) {
      if (title.includes(token)) score += title.startsWith(token) || title.includes(` ${token}`) ? 4 : 3;
      else if (context.includes(token)) score += 1.5;
      else if (extra.includes(token)) score += 1;
      else return;
    }
    if (!e.p) score += 1;
    scored.push({ e, score, i });
  });
  return scored.sort((a, b) => b.score - a.score || a.i - b.i).slice(0, 40).map((r) => r.e);
}

function render(results: Entry[], query: string): void {
  if (!list || !status) return;
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
  list.innerHTML = results
    .map(
      (e) =>
        `<li><a href="${escape(e.u)}"><span class="where">${escape(e.p ? `${e.s} · ${e.p}` : e.s)}</span>` +
        `<span class="what">${highlight(e.t, tokens)}</span>${e.x ? `<span class="why">${escape(e.x)}</span>` : ''}</a></li>`,
    )
    .join('');
  status.textContent = !query.trim()
    ? HINT
    : results.length
      ? `${results.length} ${results.length === 1 ? 'result' : 'results'}${results.length === 40 ? ', showing the first 40' : ''}.`
      : `Nothing matches “${query.trim()}”. Try a lab number, a route type or a command.`;
}

function load(url: string): Promise<Entry[]> {
  return fetch(url)
    .then((r) => {
      if (!r.ok) throw new Error(`search index: HTTP ${r.status}`);
      return r.json() as Promise<Entry[]>;
    })
    .catch((error: unknown) => {
      index = undefined;
      throw error;
    });
}

async function update(): Promise<void> {
  if (!input || !index || !list || !status) return;
  const query = input.value;
  try {
    render(rank(await index, query), query);
  } catch {
    list.innerHTML = '';
    status.textContent = 'The search index could not be loaded. Close search and open it again to retry.';
  }
}

function open(): void {
  if (!dialog || !input || dialog.open) return;
  index ??= load(dialog.dataset.index!);
  dialog.showModal();
  input.select();
  void update();
}

if (dialog && input && list) {
  for (const trigger of document.querySelectorAll('[data-search-open]')) trigger.addEventListener('click', open);
  document.addEventListener('keydown', (e) => {
    const target = e.target as HTMLElement;
    const typing = target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName);
    if ((e.key === '/' && !typing) || (e.key.toLowerCase() === 'k' && (e.metaKey || e.ctrlKey))) {
      e.preventDefault();
      open();
    }
  });
  input.addEventListener('input', () => {
    index ??= load(dialog.dataset.index!);
    void update();
  });
  // A result can be a heading on this page, where following the link does not unload the dialog.
  list.addEventListener('click', (e) => {
    if ((e.target as HTMLElement).closest('a')) dialog.close();
  });
  dialog.addEventListener('click', (e) => {
    if (e.target === dialog) dialog.close();
  });
  dialog.addEventListener('keydown', (e) => {
    const links = [...list.querySelectorAll('a')];
    const at = links.indexOf(document.activeElement as HTMLAnchorElement);
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const next = e.key === 'ArrowDown' ? at + 1 : at - 1;
      if (next < 0) input.focus();
      else links[Math.min(next, links.length - 1)]?.focus();
    } else if (e.key === 'Enter' && document.activeElement === input) {
      e.preventDefault();
      links[0]?.click();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      dialog.close();
    }
  });
}
