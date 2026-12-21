import { markOverflow } from './scroll.ts';

// Draws the repository's Mermaid flowcharts in the page's own colours. Until Mermaid loads, and if it
// fails, the reader sees the diagram source. The source stays available under each drawing.
const figures = [...document.querySelectorAll<HTMLElement>('[data-diagram]')];
// A wide diagram may shrink this far to fit its column before it scrolls instead. Below it the text is too small.
const MIN_SCALE = 0.75;

function size(svg: SVGSVGElement, minScale = MIN_SCALE): void {
  const natural = svg.viewBox.baseVal.width;
  const box = svg.parentElement!;
  const pad = parseFloat(getComputedStyle(box).paddingLeft) * 2;
  if (natural) svg.style.width = `${Math.min(natural, Math.max(box.clientWidth - pad, natural * minScale))}px`;
}

function fit(): void {
  for (const svg of document.querySelectorAll<SVGSVGElement>('.diagram-scroll svg')) size(svg);
  markOverflow();
}

// One dialog shows any diagram as large as the window allows. The drawing moves in and back out.
let viewer: HTMLDialogElement | undefined;

function expand(figure: HTMLElement): void {
  const svg = figure.querySelector<SVGSVGElement>('.diagram-scroll svg');
  if (!svg) return;
  if (!viewer) {
    viewer = document.createElement('dialog');
    viewer.className = 'diagram-viewer';
    viewer.setAttribute('aria-label', 'Diagram at full size');
    viewer.innerHTML = '<div class="viewer-bar"><span class="code-lang">Diagram</span><button type="button" class="copy">Close</button></div><div class="scroll viewer-body"></div>';
    viewer.querySelector('button')!.addEventListener('click', () => viewer!.close());
    viewer.addEventListener('click', (e) => e.target === viewer && viewer!.close());
    document.body.append(viewer);
  }
  const body = viewer.querySelector<HTMLElement>('.viewer-body')!;
  const home = svg.parentElement!;
  body.append(svg);
  viewer.showModal();
  size(svg, 0.6);
  markOverflow(viewer);
  viewer.addEventListener(
    'close',
    () => {
      home.append(svg);
      fit();
      figure.querySelector<HTMLButtonElement>('[data-expand]')?.focus();
    },
    { once: true },
  );
}

async function draw(): Promise<void> {
  const { default: mermaid } = await import('mermaid');
  const narrow = matchMedia('(max-width: 720px)').matches;
  const css = getComputedStyle(document.documentElement);
  const token = (name: string) => css.getPropertyValue(`--restack-color-${name}`).trim();
  const mono = css.getPropertyValue('--restack-font-family-mono').trim();
  mermaid.initialize({
    startOnLoad: false,
    securityLevel: 'strict',
    theme: 'base',
    fontFamily: mono,
    flowchart: { useMaxWidth: false, padding: 10, nodeSpacing: 28, rankSpacing: 32, wrappingWidth: 150 },
    themeVariables: {
      darkMode: true,
      fontFamily: mono,
      fontSize: '13px',
      background: token('surface'),
      primaryColor: token('surface-raised'),
      primaryBorderColor: token('border-strong'),
      primaryTextColor: token('text-strong'),
      secondaryColor: token('surface-sunken'),
      tertiaryColor: token('surface-sunken'),
      lineColor: token('text-subtle'),
      textColor: token('text-secondary'),
      edgeLabelBackground: token('surface'),
      clusterBkg: token('surface-sunken'),
      clusterBorder: token('border'),
      titleColor: token('text-secondary'),
      dropShadow: 'none',
    },
  });

  for (const [i, figure] of figures.entries()) {
    const source = figure.querySelector('.diagram-source');
    const scroll = figure.querySelector('.diagram-scroll');
    if (!source || !scroll) continue;
    const text = source.textContent ?? '';
    // A long left-to-right chain is unreadable on a phone. Draw the same nodes and edges top to bottom there.
    const turned = narrow && /^\s*flowchart\s+(LR|RL)\b/.test(text);
    try {
      const { svg } = await mermaid.render(`diagram-${i}`, turned ? text.replace(/^(\s*flowchart\s+)(LR|RL)\b/, '$1TB') : text);
      scroll.innerHTML = svg;
      const drawn = scroll.querySelector('svg');
      drawn?.removeAttribute('width');
      drawn?.style.removeProperty('max-width');
      const bar = document.createElement('div');
      bar.className = 'code-bar';
      bar.innerHTML = '<span class="code-lang">Diagram</span><button type="button" class="copy" data-expand>Full size</button>';
      bar.querySelector('button')!.addEventListener('click', () => expand(figure));
      figure.prepend(bar);
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = 'Diagram source';
      const pre = document.createElement('pre');
      pre.textContent = text;
      details.append(summary, pre);
      const hint = document.createElement('p');
      hint.className = 'scroll-hint';
      hint.textContent = 'Scroll sideways to see the whole diagram.';
      figure.append(hint);
      if (turned) {
        const note = document.createElement('p');
        note.className = 'scroll-hint turned';
        note.textContent = 'Drawn top to bottom to fit this screen. The source runs left to right.';
        figure.append(note);
      }
      figure.append(details);
      figure.dataset.state = 'rendered';
    } catch (error) {
      figure.dataset.state = 'error';
      console.error(`Diagram ${i + 1} could not be drawn`, error);
    }
  }
  fit();
  addEventListener('resize', () => requestAnimationFrame(fit));
}

if (figures.length) void draw();
