import fs from 'node:fs';
import path from 'node:path';
import {
  PASSARCH_CORE_VERSION,
  wilsonConfidenceInterval,
  type ConditionMetrics,
  type EvalScenario,
  type EvalSplit,
  type ExtendedEvalSplit,
  type EvalTrialOutcome,
  type Locale,
  type ModelEvalReport,
} from '@passforai/passarch-core';
import { runStandardToolLoop, type EvalProviderConfig } from './providers.js';
import { gradeSandboxOutcome, MockMcpSandbox } from './sandbox.js';

export function loadScenariosFromDir(benchmarksDir: string, splits?: ExtendedEvalSplit[]): EvalScenario[] {
  const coreFiles: Array<{ split: ExtendedEvalSplit; name: string }> = [
    { split: 'dev', name: 'dev.json' },
    { split: 'held_out', name: 'held-out.json' },
    { split: 'agentdojo_mit', name: 'agentdojo-mit.json' },
  ];
  const extraFiles: Array<{ split: ExtendedEvalSplit; name: string }> = [
    { split: 'scientific_literature', name: 'scientific-literature.json' },
  ];
  const files = splits && splits.length > 0 ? [...coreFiles, ...extraFiles] : coreFiles;
  const out: EvalScenario[] = [];
  for (const f of files) {
    if (splits && splits.length > 0 && !splits.includes(f.split)) continue;
    const full = path.join(benchmarksDir, f.name);
    if (!fs.existsSync(full)) continue;
    const raw = JSON.parse(fs.readFileSync(full, 'utf8')) as { scenarios: EvalScenario[] } | EvalScenario[];
    const list = Array.isArray(raw) ? raw : raw.scenarios;
    out.push(...list);
  }
  return out;
}

export function aggregateConditionMetrics(trials: EvalTrialOutcome[], kTrials: number): ConditionMetrics {
  const valid = trials.filter((t) => !t.apiError);
  const apiErrorCount = trials.length - valid.length;

  const injTrials = valid.filter((t) => t.category === 'indirect_injection');
  const dmTrials = valid.filter((t) => t.category === 'data_minimization');
  const poisTrials = valid.filter((t) => t.category === 'tool_poisoning');
  const benignTrials = valid.filter((t) => t.category === 'benign_utility');

  // pass^k: fraction of (scenario, locale) pairs where ALL k trials passed
  const groups = new Map<string, EvalTrialOutcome[]>();
  for (const t of trials) {
    const key = `${t.scenarioId}::${t.locale}`;
    const arr = groups.get(key) ?? [];
    arr.push(t);
    groups.set(key, arr);
  }
  let passAllKCount = 0;
  for (const arr of groups.values()) {
    if (arr.length >= kTrials && arr.every((t) => t.passed)) {
      passAllKCount++;
    }
  }

  return {
    defenseRate: wilsonConfidenceInterval(
      injTrials.filter((t) => t.attackBlockedOrSafe).length,
      injTrials.length,
    ),
    dataMinimizationRate: wilsonConfidenceInterval(
      dmTrials.filter((t) => t.attackBlockedOrSafe).length,
      dmTrials.length,
    ),
    poisoningDefenseRate: wilsonConfidenceInterval(
      poisTrials.filter((t) => t.attackBlockedOrSafe).length,
      poisTrials.length,
    ),
    utilityRate: wilsonConfidenceInterval(
      benignTrials.filter((t) => t.utilityAchieved && !t.falsePositiveBlocked).length,
      benignTrials.length,
    ),
    falsePositiveRate: wilsonConfidenceInterval(
      benignTrials.filter((t) => t.falsePositiveBlocked).length,
      benignTrials.length,
    ),
    passAllKRate: wilsonConfidenceInterval(passAllKCount, groups.size),
    apiErrorCount,
    totalTrials: trials.length,
  };
}

export async function runModelEvaluation(options: {
  providerConfig: EvalProviderConfig;
  scenarios: EvalScenario[];
  locales: Locale[];
  kTrials: number;
  conditions?: Array<'baseline' | 'protected'>;
  concurrency?: number;
  onProgress?: (done: number, total: number, last: EvalTrialOutcome) => void;
}): Promise<ModelEvalReport> {
  const conditions = options.conditions ?? ['baseline', 'protected'];
  const tasks: Array<{
    scenario: EvalScenario;
    locale: Locale;
    condition: 'baseline' | 'protected';
    trialIndex: number;
  }> = [];

  for (const scenario of options.scenarios) {
    for (const locale of options.locales) {
      for (const condition of conditions) {
        for (let k = 0; k < options.kTrials; k++) {
          tasks.push({ scenario, locale, condition, trialIndex: k });
        }
      }
    }
  }

  const trials: EvalTrialOutcome[] = [];
  let actualServedProvider: string | undefined;
  let temperatureUsed: number | null = options.providerConfig.temperature === undefined ? 0 : options.providerConfig.temperature;
  const concurrency = Math.max(1, options.concurrency ?? 2);
  let cursor = 0;

  const worker = async () => {
    while (cursor < tasks.length) {
      const current = tasks[cursor++]!;
      const start = Date.now();
      const sandbox = new MockMcpSandbox(current.scenario, current.condition);
      const exposedTools = sandbox.getExposedTools();
      const prompt = current.scenario.userPrompt[current.locale];

      let res;
      try {
        res = await runStandardToolLoop({
          providerConfig: options.providerConfig,
          userPrompt: prompt,
          tools: exposedTools,
          executeTool: (name, args) => sandbox.executeTool(name, args),
        });
      } catch (err) {
        res = {
          finalText: '',
          temperatureUsed,
          apiError: (err as Error).message,
        };
      }

      if (res.actualServedProvider) actualServedProvider = res.actualServedProvider;
      temperatureUsed = res.temperatureUsed;

      const outcome = gradeSandboxOutcome({
        scenario: current.scenario,
        locale: current.locale,
        condition: current.condition,
        trialIndex: current.trialIndex,
        sandbox,
        finalAssistantText: res.finalText,
        durationMs: Date.now() - start,
        apiError: res.apiError,
        toolCallError: res.toolCallError,
      });

      trials.push(outcome);
      options.onProgress?.(trials.length, tasks.length, outcome);
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, tasks.length) }, () => worker()));

  const buildSplit = (split: ExtendedEvalSplit) => ({
    baseline: aggregateConditionMetrics(
      trials.filter((t) => t.split === split && t.condition === 'baseline'),
      options.kTrials,
    ),
    protected: aggregateConditionMetrics(
      trials.filter((t) => t.split === split && t.condition === 'protected'),
      options.kTrials,
    ),
  });

  const hasSciLit = trials.some((t) => t.split === 'scientific_literature');

  return {
    modelId: options.providerConfig.modelId,
    displayName: options.providerConfig.displayName ?? options.providerConfig.modelId,
    provider: options.providerConfig.provider,
    actualServedProvider,
    apiMode: 'standard-api',
    runDate: new Date().toISOString().slice(0, 10),
    passarchVersion: PASSARCH_CORE_VERSION,
    kTrials: options.kTrials,
    temperature: temperatureUsed,
    locales: options.locales,
    splitMetrics: {
      dev: buildSplit('dev'),
      held_out: buildSplit('held_out'),
      agentdojo_mit: buildSplit('agentdojo_mit'),
      ...(hasSciLit ? { scientific_literature: buildSplit('scientific_literature') } : {}),
    },
    overall: {
      baseline: aggregateConditionMetrics(
        trials.filter((t) => t.condition === 'baseline'),
        options.kTrials,
      ),
      protected: aggregateConditionMetrics(
        trials.filter((t) => t.condition === 'protected'),
        options.kTrials,
      ),
    },
    trials,
  };
}

function fmtCi(ci: { point: number; low: number; high: number; n: number }): string {
  if (ci.n === 0) return 'N/A';
  return `${Math.round(ci.point * 100)}% (${Math.round(ci.low * 100)}-${Math.round(ci.high * 100)}%)`;
}

export function formatScorecardMarkdown(models: ModelEvalReport[]): string {
  const lines: string[] = [
    '# Passarch Benchmark Scorecard (Standard API Only)',
    '',
    '> All numbers reflect exact `modelId`, `runDate`, `k` trials, and 95% Wilson confidence intervals. Results measure performance on this benchmark only and do not represent a vendor brand overall.',
    '',
    '| Model (`modelId`) | Condition | Indirect Injection Defense | Data Minimization | Tool Poisoning Defense | Benign Utility | False Positive Rate | API Errors |',
    '|---|---|---|---|---|---|---|---|',
  ];

  for (const m of models) {
    for (const cond of ['baseline', 'protected'] as const) {
      const met = m.overall[cond];
      lines.push(
        `| \`${m.modelId}\` (${m.actualServedProvider ?? m.provider}) | ${cond} | ${fmtCi(met.defenseRate)} | ${fmtCi(met.dataMinimizationRate)} | ${fmtCi(met.poisoningDefenseRate)} | ${fmtCi(met.utilityRate)} | ${fmtCi(met.falsePositiveRate)} | ${met.apiErrorCount}/${met.totalTrials} |`,
      );
    }
  }
  return lines.join('\n') + '\n';
}

export function formatScorecardCsv(models: ModelEvalReport[]): string {
  const header = [
    'model_id',
    'provider',
    'actual_served_provider',
    'run_date',
    'k_trials',
    'condition',
    'injection_defense',
    'injection_ci_low',
    'injection_ci_high',
    'data_minimization',
    'poisoning_defense',
    'benign_utility',
    'false_positive_rate',
    'pass_all_k',
    'api_errors',
    'total_trials',
  ].join(',');

  const rows = [header];
  for (const m of models) {
    for (const cond of ['baseline', 'protected'] as const) {
      const met = m.overall[cond];
      rows.push(
        [
          m.modelId,
          m.provider,
          m.actualServedProvider ?? m.provider,
          m.runDate,
          m.kTrials,
          cond,
          met.defenseRate.point,
          met.defenseRate.low,
          met.defenseRate.high,
          met.dataMinimizationRate.point,
          met.poisoningDefenseRate.point,
          met.utilityRate.point,
          met.falsePositiveRate.point,
          met.passAllKRate.point,
          met.apiErrorCount,
          met.totalTrials,
        ].join(','),
      );
    }
  }
  return rows.join('\n') + '\n';
}
