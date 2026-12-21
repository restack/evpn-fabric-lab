import { execFileSync } from 'node:child_process';
import { repoRoot } from './repo.ts';

export interface Selection {
  lab: string;
  scenarios: string[];
}

// `make help` reads the same table: the LAB values the runner accepts and each one's fault scenarios.
const DUMP = `
import json, sys
sys.path.insert(0, sys.argv[1])
from scripts.runtime import LABS
print(json.dumps([{"lab": name, "scenarios": list(spec.scenarios)} for name, spec in LABS.items()]))
`;

let selections: Selection[] | undefined;

export function labSelections(): Selection[] {
  selections ??= JSON.parse(
    execFileSync(process.env.PYTHON ?? 'python3', ['-c', DUMP, repoRoot], { cwd: repoRoot, encoding: 'utf8' }),
  ) as Selection[];
  return selections;
}
