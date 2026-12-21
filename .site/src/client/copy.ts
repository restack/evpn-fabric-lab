// Copies a code block exactly as the repository wrote it. The renderer adds one final newline, which is dropped.
const live = document.createElement('p');
live.className = 'sr-only';
live.setAttribute('role', 'status');
document.body.append(live);

async function write(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

for (const button of document.querySelectorAll<HTMLButtonElement>('[data-copy]')) {
  const code = button.closest('.code')?.querySelector('code');
  if (!code) continue;
  const lang = button.closest<HTMLElement>('.code')?.dataset.lang ?? 'code';
  button.hidden = false;
  button.setAttribute('aria-label', `Copy ${lang} block`);
  let timer = 0;
  button.addEventListener('click', async () => {
    const ok = await write((code.textContent ?? '').replace(/\n$/, ''));
    if (!ok) {
      const range = document.createRange();
      range.selectNodeContents(code);
      getSelection()?.removeAllRanges();
      getSelection()?.addRange(range);
    }
    button.dataset.state = ok ? 'done' : 'failed';
    button.textContent = ok ? 'Copied' : 'Press Ctrl+C';
    live.textContent = ok ? 'Copied to the clipboard.' : 'Copy failed. The block is selected. Press Ctrl+C to copy it.';
    clearTimeout(timer);
    timer = window.setTimeout(() => {
      delete button.dataset.state;
      button.textContent = 'Copy';
      live.textContent = '';
    }, 2000);
  });
}
