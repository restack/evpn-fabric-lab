// Marks the contents entry for the section being read.
const links = [...document.querySelectorAll<HTMLAnchorElement>('[data-toc] a[href^="#"]')];

if (links.length) {
  const byId = new Map<string, HTMLAnchorElement[]>();
  for (const a of links) {
    const id = decodeURIComponent(a.hash.slice(1));
    byId.set(id, [...(byId.get(id) ?? []), a]);
  }
  const headings = [...byId.keys()].map((id) => document.getElementById(id)).filter((h): h is HTMLElement => !!h);
  let current = '';
  const update = () => {
    const line = innerHeight * 0.25;
    let active = headings[0]?.id ?? '';
    for (const h of headings) if (h.getBoundingClientRect().top <= line) active = h.id;
    if (active === current) return;
    for (const a of byId.get(current) ?? []) a.removeAttribute('aria-current');
    for (const a of byId.get(active) ?? []) a.setAttribute('aria-current', 'location');
    current = active;
  };
  let queued = false;
  addEventListener(
    'scroll',
    () => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => {
        queued = false;
        update();
      });
    },
    { passive: true },
  );
  update();
}
