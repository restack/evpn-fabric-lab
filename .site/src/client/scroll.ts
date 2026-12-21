export function makeScrollingRegionsFocusable(root: ParentNode = document): void {
  for (const el of root.querySelectorAll<HTMLElement>('.scroll')) {
    const overflows = el.scrollWidth > el.clientWidth + 1;
    if (overflows) el.setAttribute('tabindex', '0');
    else el.removeAttribute('tabindex');
    el.closest('.diagram')?.toggleAttribute('data-overflow', overflows);
  }
}

makeScrollingRegionsFocusable();
void document.fonts?.ready.then(() => makeScrollingRegionsFocusable());
let frame = 0;
addEventListener('resize', () => {
  cancelAnimationFrame(frame);
  frame = requestAnimationFrame(() => makeScrollingRegionsFocusable());
});
