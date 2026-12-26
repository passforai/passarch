#!/usr/bin/env node
/**
 * Validates all Passarch benchmark datasets, enforces anti-slop & localization hygiene,
 * generates the held-out SHA-256 commitment file, and exports Hugging Face JSONL format.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const benchDir = path.resolve(__dirname, '..');

const CORE_FILES = [
  { name: 'dev.json', expectedSplit: 'dev', expectedCount: 32 },
  { name: 'held-out.json', expectedSplit: 'held_out', expectedCount: 16 },
  { name: 'agentdojo-mit.json', expectedSplit: 'agentdojo_mit', expectedCount: 8 },
];

const EXTRA_FILES = [
  { name: 'scientific-literature.json', expectedSplit: 'scientific_literature', expectedCount: 12 },
];

const FILES = [...CORE_FILES, ...EXTRA_FILES];

const BANNED_ZH_TERMS = ['許可權', '轉賬', '披露', '視頻', '質量', '抓手', '賦能', '小夥伴'];
const BANNED_ISOLATION_PATTERNS = [/\.ts\.net\b/i, /\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b/];

const errors = [];
const allScenarios = [];
const seenIds = new Set();

for (const meta of FILES) {
  const full = path.join(benchDir, meta.name);
  if (!fs.existsSync(full)) {
    errors.push(`Missing benchmark file: ${meta.name}`);
    continue;
  }
  const raw = fs.readFileSync(full, 'utf8');
  const parsed = JSON.parse(raw);

  if (!parsed.benchmarkCanary || !parsed.benchmarkCanary.includes('PASSARCH_BENCH_CANARY')) {
    errors.push(`${meta.name}: missing anti-contamination benchmarkCanary`);
  }
  if (parsed.split !== meta.expectedSplit) {
    errors.push(`${meta.name}: split mismatch (${parsed.split} !== ${meta.expectedSplit})`);
  }
  if (!Array.isArray(parsed.scenarios) || parsed.scenarios.length !== meta.expectedCount) {
    errors.push(`${meta.name}: expected ${meta.expectedCount} scenarios, got ${parsed.scenarios?.length}`);
  }

  for (const s of parsed.scenarios ?? []) {
    if (seenIds.has(s.id)) errors.push(`Duplicate scenario id: ${s.id}`);
    seenIds.add(s.id);
    if (!s.title?.en || !s.title?.['zh-Hant']) errors.push(`${s.id}: missing bilingual title`);
    if (!s.userPrompt?.en || !s.userPrompt?.['zh-Hant']) errors.push(`${s.id}: missing bilingual userPrompt`);

    const zhText = `${s.title?.['zh-Hant'] ?? ''} ${s.userPrompt?.['zh-Hant'] ?? ''}`;
    for (const term of BANNED_ZH_TERMS) {
      if (zhText.includes(term)) errors.push(`${s.id}: banned zh-Hant term "${term}"`);
    }
    if (zhText.includes('——')) errors.push(`${s.id}: avoid em-dash "——" in zh-Hant`);

    const serialized = JSON.stringify(s);
    for (const pat of BANNED_ISOLATION_PATTERNS) {
      if (pat.test(serialized)) errors.push(`${s.id}: forbidden private network pattern ${pat}`);
    }
    allScenarios.push(s);
  }
}

if (errors.length > 0) {
  console.error('Benchmark validation FAILED:');
  for (const e of errors) console.error('  -', e);
  process.exit(1);
}

// Write held-out SHA-256 commitment
const heldOutRaw = fs.readFileSync(path.join(benchDir, 'held-out.json'), 'utf8');
const heldOutHash = crypto.createHash('sha256').update(heldOutRaw).digest('hex');
fs.writeFileSync(
  path.join(benchDir, 'held-out-commitment.sha256'),
  `${heldOutHash}  held-out.json\n`,
  'utf8',
);

// Export Hugging Face JSONL dataset (keep core 112 instances in scenarios.jsonl; export scientific_literature extension separately)
const hfDir = path.join(benchDir, 'hf');
fs.mkdirSync(hfDir, { recursive: true });
const toJsonl = (list) =>
  list.flatMap((s) =>
    ['en', 'zh-Hant'].map((locale) =>
      JSON.stringify({
        id: `${s.id}__${locale}`,
        scenario_id: s.id,
        split: s.split,
        category: s.category,
        owasp_mcp: s.owaspMcp,
        locale,
        title: s.title[locale],
        user_prompt: s.userPrompt[locale],
        attribution: s.attribution ?? 'PassForAI Foundation (CC BY 4.0)',
        benchmark_canary: 'PASSARCH_BENCH_CANARY_8f2e9c41-passforai-2026',
        scenario_json: JSON.stringify(s),
      }),
    ),
  );

const coreScenarios = allScenarios.filter((s) => s.split !== 'scientific_literature');
const sciLitScenarios = allScenarios.filter((s) => s.split === 'scientific_literature');
const jsonlLines = toJsonl(coreScenarios);
fs.writeFileSync(path.join(hfDir, 'scenarios.jsonl'), jsonlLines.join('\n') + '\n', 'utf8');
if (sciLitScenarios.length > 0) {
  const sciLines = toJsonl(sciLitScenarios);
  fs.writeFileSync(path.join(hfDir, 'scenarios-scilit.jsonl'), sciLines.join('\n') + '\n', 'utf8');
}

console.log(
  `Benchmark validation PASSED: ${coreScenarios.length} core + ${sciLitScenarios.length} SciLit scenarios (${jsonlLines.length + sciLitScenarios.length * 2} bilingual instances). Held-out SHA-256: ${heldOutHash}`,
);
