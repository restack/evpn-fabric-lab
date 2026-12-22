import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

export const EVE_DOWNLOAD_DOC = 'labs/03-evpn-l2/eve-native.md';
export const EVE_DOWNLOAD_DIR = '/eve/7.4.0-2/';

export const EVE_DOWNLOADS = [
  {
    file: 'efl-native-base.zip',
    profile: 'base',
    shape: '6 nodes, 6 links',
    bytes: 6435,
    sha256: '25f42ea533f8a003244563925144dd8a46f41aaf007271976ba8546ff7beb2cd',
  },
  {
    file: 'efl-native-leaf3.zip',
    profile: 'leaf3',
    shape: '7 nodes, 8 links',
    bytes: 8138,
    sha256: '6a2a5470854ec5efe74bb192fd19b7a071533b6e1f7163d39c10207540caa4e8',
  },
] as const;

export function downloadPath(file: string): string {
  return `${EVE_DOWNLOAD_DIR}${file}`;
}

export function downloadProblems(root: string, served: string[]): string[] {
  const problems: string[] = [];
  const wanted = new Map<string, (typeof EVE_DOWNLOADS)[number]>(EVE_DOWNLOADS.map((d) => [downloadPath(d.file), d]));
  for (const p of served.filter((p) => p.startsWith('/eve/'))) {
    if (!wanted.has(p)) problems.push(`${p} is under /eve/ but not an approved download`);
  }
  for (const [p, d] of wanted) {
    if (!served.includes(p)) {
      problems.push(`${p} is missing`);
      continue;
    }
    const data = readFileSync(path.join(root, p));
    const sha256 = createHash('sha256').update(data).digest('hex');
    if (data.length !== d.bytes || sha256 !== d.sha256) {
      problems.push(`${p} is ${data.length} bytes with SHA-256 ${sha256}, not the approved ${d.bytes} bytes ${d.sha256}`);
    }
  }
  return problems;
}
