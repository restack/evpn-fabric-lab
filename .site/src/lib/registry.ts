import { execFileSync } from 'node:child_process';
import { repoRoot } from './repo.ts';

const PRINT_SCENARIOS = 'import json; from scripts.runtime import SCENARIOS; print(json.dumps(SCENARIOS))';

let scenarios: Map<string, string[]> | undefined;

export function runnerScenarios(): Map<string, string[]> {
  scenarios ??= new Map(
    Object.entries(JSON.parse(execFileSync(process.env.PYTHON ?? 'python3', ['-c', PRINT_SCENARIOS], { cwd: repoRoot, encoding: 'utf8' })) as Record<string, string[]>),
  );
  return scenarios;
}
