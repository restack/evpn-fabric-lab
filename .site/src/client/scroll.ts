// A region that scrolls sideways needs a tab stop so keyboard users can scroll it. One that fits does not.
export function markOverflow(root: ParentNode = document): void {
  for (const el of root.querySelectorAll<HTMLElement>('.scroll')) {
    const overflows = el.scrollWidth > el.clientWidth + 1;
    if (overflows) el.setAttribute('tabindex', '0');
    else el.removeAttribute('tabindex');
    el.closest('.diagram')?.toggleAttribute('data-overflow', overflows);
  }
}

markOverflow();
// Web fonts change text widths after the first layout.
void document.fonts?.ready.then(() => markOverflow());
let frame = 0;
addEventListener('resize', () => {
  cancelAnimationFrame(frame);
  frame = requestAnimationFrame(() => markOverflow());
});
