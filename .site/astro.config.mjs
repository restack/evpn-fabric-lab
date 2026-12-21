import { defineConfig } from 'astro/config';
import { fileURLToPath } from 'node:url';
import { siteBase } from './src/lib/base.ts';

process.env.EFL_SITE_REPO_ROOT ??= fileURLToPath(new URL('..', import.meta.url));

const base = siteBase(process.env.SITE_BASE);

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
