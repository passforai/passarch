import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

// Copy root README.md into packages/core and packages/cli so npm tarballs include documentation
const rootReadme = path.join(root, 'README.md');
for (const pkg of ['core', 'cli']) {
  fs.copyFileSync(rootReadme, path.join(root, 'packages', pkg, 'README.md'));
}

// Bundle Passarch-Bench scenario files into packages/cli/benchmarks so standalone `npx @passforai/passarch eval` works
const benchSrc = path.join(root, 'benchmarks');
const benchDst = path.join(root, 'packages', 'cli', 'benchmarks');
fs.mkdirSync(benchDst, { recursive: true });
for (const fname of ['dev.json', 'held-out.json', 'agentdojo-mit.json', 'scientific-literature.json', 'held-out-commitment.sha256']) {
  fs.copyFileSync(path.join(benchSrc, fname), path.join(benchDst, fname));
}
