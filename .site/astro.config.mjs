import { defineConfig } from 'astro/config';
import { fileURLToPath } from 'node:url';

// Page modules read repository files from here at build time.
process.env.EFL_SITE_REPO_ROOT ??= fileURLToPath(new URL('..', import.meta.url));

// SITE_BASE serves the site under a path such as /evpn-fabric-lab/. SITE_URL is optional and only adds
// absolute canonical URLs; nothing else assumes a domain.
const base = `/${(process.env.SITE_BASE ?? '').replace(/^\/+|\/+$/g, '')}/`.replace(/^\/\/$/, '/');

export default defineConfig({
  site: process.env.SITE_URL || undefined,
  base,
  trailingSlash: 'always',
  build: { format: 'directory' },
  devToolbar: { enabled: false },
  markdown: { syntaxHighlight: false },
  // Mermaid's chunks are large but load only on pages that have a diagram.
  vite: { build: { chunkSizeWarningLimit: 1600 } },
});
