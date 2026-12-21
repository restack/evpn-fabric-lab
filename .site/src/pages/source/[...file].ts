import { readFileSync } from 'node:fs';
import path from 'node:path';
import { model } from '../../lib/content.ts';
import { repoRoot } from '../../lib/repo.ts';

// Images that rendered documents embed, served from their repository path.
export function getStaticPaths() {
  const m = model(import.meta.env.BASE_URL);
  const images = new Set([...m.docs.values(), m.readme].flatMap((d) => d.images));
  return [...images].map((file) => ({ params: { file } }));
}

export function GET({ params }: { params: { file: string } }): Response {
  return new Response(readFileSync(path.join(repoRoot, params.file)));
}
