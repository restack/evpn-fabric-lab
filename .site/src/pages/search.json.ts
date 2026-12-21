import { model } from '../lib/content.ts';
import { searchIndex } from '../lib/search.ts';

export function GET(): Response {
  return new Response(JSON.stringify(searchIndex(model(import.meta.env.BASE_URL))), {
    headers: { 'content-type': 'application/json' },
  });
}
