import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  approveGrantInState,
  buildLockServerEntry,
  PASSARCH_CORE_VERSION,
  runStaticAudit,
  verifyServerToolsAgainstLock,
  type EvalSplit,
  type ExtendedEvalSplit,
  type GuardMode,
  type Locale,
  type UncoveredItem,
} from '@passforai/passarch-core';
import {
  listSessionIds,
  loadLockfile,
  MalformedLockfileError,
  readAuditLogs,
  resolveLockfilePath,
  updateLockfile,
  withSessionState,
  writeDefaultConfigFile,
} from './config-store.js';
import { discoverMcpEnvironment } from './discovery/clients.js';
import { formatScorecardCsv, formatScorecardMarkdown, loadScenariosFromDir, runModelEvaluation } from './eval/runner.js';
import type { ProviderKind } from './eval/providers.js';
import { handleClaudeCodeHookPayload, handleCursorHookPayload, installHooksConfig } from './hooks/adapter.js';
import { probeStdioServer } from './probe/prober.js';
import { runStdioWrap } from './proxy/stdio-wrap.js';
import { renderOfflineAuditHtml } from './reporters/html-report.js';
import { formatAuditAsSarif } from './reporters/sarif.js';
import { formatAuditTerminal, formatLockVerifyTerminal, formatLogsTerminal } from './reporters/terminal.js';

function printHelp(): void {
  const txt = `Passarch v${PASSARCH_CORE_VERSION} — Local AI Agent Security Auditor, Guard & Benchmark (PassForAI Foundation)

Usage:
  passarch audit [options]           Zero-cloud static scan (Level 0 default; --probe for explicit Level 1)
  passarch pin [options]             Pin MCP tool schemas to passarch.lock.json (RFC 8785 JCS)
  passarch verify [options]          Verify live/probed schemas against passarch.lock.json (Rug-Pull check)
  passarch install-hooks [options]   Install Claude Code or Cursor hooks (shared session taint guard)
  passarch hook <client> [options]   Hook handler invoked by Claude Code / Cursor (reads JSON stdin)
  passarch wrap [options] -- <cmd>   Raw JSON-RPC stdio MCP wrapper with Win32 Job Object & TOFU lock
  passarch approve <code> [options]  Approve a paused confirm-mode request (--once | --session | --allow-dest)
  passarch log [options]             Inspect redacted causal runtime audit logs
  passarch eval [options]            Run reproducible offline Mock MCP privacy & injection benchmark
  passarch init [--force]            Create a minimal passarch.yaml override config

Common Options:
  --lang <en|zh-Hant>                Output language (default: en)
  --json                             Machine-readable JSON output
  --no-color                         Disable ANSI colors
  --help, -h                         Show help
  --version, -v                      Show version
`;
  process.stdout.write(txt);
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) {
    const val = args[idx + 1]!;
    if (!val.startsWith('-')) return val;
  }
  return undefined;
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function openFileInBrowser(filePath: string): void {
  if (process.platform === 'win32') {
    spawn('cmd.exe', ['/c', 'start', '', filePath], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
  } else if (process.platform === 'darwin') {
    spawn('open', [filePath], { detached: true, stdio: 'ignore' }).unref();
  } else {
    spawn('xdg-open', [filePath], { detached: true, stdio: 'ignore' }).unref();
  }
}

async function readStdinAll(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function cmdAudit(args: string[]): Promise<number> {
  if (hasFlag(args, '--help') || hasFlag(args, '-h')) {
    process.stdout.write(
      'Usage: passarch audit [--config <path>] [--ci] [--probe --yes] [--format text|json|sarif|html] [--json] [--sarif <file>] [--html <file>] [--open] [--fail-on critical|high|medium|low] [--lang en|zh-Hant]\n',
    );
    return 0;
  }
  if (hasFlag(args, '--config') && !getFlagValue(args, '--config')) {
    process.stderr.write('[passarch] --config requires a file path.\n');
    return 2;
  }
  const explicitConfig = getFlagValue(args, '--config');
  const ciMode = hasFlag(args, '--ci');
  const probe = hasFlag(args, '--probe');
  const yes = hasFlag(args, '--yes');
  const formatFlag = getFlagValue(args, '--format')?.toLowerCase();
  const failOn = getFlagValue(args, '--fail-on')?.toLowerCase();
  const asJson = hasFlag(args, '--json') || formatFlag === 'json';
  const asSarifStdout = formatFlag === 'sarif';
  const asHtmlStdout = formatFlag === 'html';
  const sarifPath = getFlagValue(args, '--sarif');
  const htmlPath = getFlagValue(args, '--html');
  const openHtml = hasFlag(args, '--open');
  const lang = (getFlagValue(args, '--lang') === 'zh-Hant' ? 'zh-Hant' : 'en') as Locale;
  const color = !hasFlag(args, '--no-color') && process.stdout.isTTY;

  const discovered = discoverMcpEnvironment({ explicitConfig, ciMode });
  const extraUncovered: UncoveredItem[] = [...discovered.extraUncovered];

  if (probe) {
    if (!yes) {
      process.stderr.write(
        '[passarch] --probe will execute configured local stdio server commands with stripped sensitive env vars (NOT an OS sandbox). Pass --yes to acknowledge and execute probing.\n',
      );
      return 2;
    }
    for (const s of discovered.servers) {
      if (s.disabled || s.transport !== 'stdio') continue;
      const res = await probeStdioServer(s, { timeoutMs: 6000, withEnv: false });
      if (res.ok) {
        s.probedTools = res.tools;
      } else {
        extraUncovered.push({
          category: `probe-failed:${s.name}`,
          reasonEn: `Could not probe "${s.name}": ${res.error}`,
          reasonZh: `無法探測「${s.name}」：${res.error}`,
        });
      }
    }
  }

  const report = await runStaticAudit({
    servers: discovered.servers,
    clientsScanned: discovered.clientsScanned,
    rulesFiles: discovered.rulesFiles,
    probed: probe,
    extraUncovered,
    usesVsCodeInputVars: discovered.usesVsCodeInputVars,
    parseErrors: discovered.parseErrors,
    parseStatus: discovered.parseStatus,
  });

  if (sarifPath) {
    const sarif = formatAuditAsSarif(report, process.cwd());
    fs.writeFileSync(path.resolve(sarifPath), JSON.stringify(sarif, null, 2) + '\n', 'utf8');
  }

  if (htmlPath || openHtml) {
    const outHtml = htmlPath
      ? path.resolve(htmlPath)
      : path.join(os.tmpdir(), `passarch-audit-${Date.now()}.html`);
    fs.writeFileSync(outHtml, renderOfflineAuditHtml(report, lang), 'utf8');
    if (openHtml) openFileInBrowser(outHtml);
    if (!asJson && !asSarifStdout && !asHtmlStdout) {
      process.stderr.write(`[passarch] Offline HTML report written to ${outHtml}\n`);
    }
  }

  if (asJson) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else if (asSarifStdout) {
    process.stdout.write(JSON.stringify(formatAuditAsSarif(report, process.cwd()), null, 2) + '\n');
  } else if (asHtmlStdout) {
    process.stdout.write(renderOfflineAuditHtml(report, lang));
  } else {
    process.stdout.write(formatAuditTerminal(report, { lang, color }) + '\n');
  }

  // Exit non-zero if config failed to parse, or explicit/CI target was empty (P1-06)
  if (report.parseStatus === 'invalid') {
    return 1;
  }
  if (report.parseStatus === 'empty' && (Boolean(explicitConfig) || ciMode)) {
    return 1;
  }

  // Honor explicit --fail-on <critical|high|medium|low> threshold
  if (failOn) {
    const levels: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
    const threshold = levels[failOn];
    if (threshold !== undefined) {
      const violated =
        (threshold <= 4 && report.summary.critical > 0) ||
        (threshold <= 3 && report.summary.high > 0) ||
        (threshold <= 2 && report.summary.medium > 0) ||
        (threshold <= 1 && report.summary.low > 0);
      if (violated) return 1;
    }
  }

  // Exit non-zero in --ci mode on critical/high findings or parse errors
  if (ciMode && (report.summary.critical > 0 || report.summary.high > 0)) {
    return 1;
  }
  return 0;
}

async function cmdPinOrVerify(mode: 'pin' | 'verify', args: string[]): Promise<number> {
  const explicitConfig = getFlagValue(args, '--config');
  const lockPath = resolveLockfilePath(process.cwd(), getFlagValue(args, '--lockfile'));
  const withEnv = hasFlag(args, '--with-env');
  const targetServer = getFlagValue(args, '--server');
  const color = !hasFlag(args, '--no-color') && process.stdout.isTTY;

  const discovered = discoverMcpEnvironment({ explicitConfig });
  const targets = discovered.servers.filter(
    (s) => !s.disabled && s.transport === 'stdio' && (!targetServer || s.name === targetServer),
  );

  if (mode === 'pin') {
    // Reject malformed existing lockfile before probing/overwriting (P1-02)
    try {
      loadLockfile(lockPath);
    } catch (err) {
      const msg = err instanceof MalformedLockfileError ? err.message : (err as Error).message;
      process.stderr.write(`[passarch] ${msg}\n`);
      return 1;
    }

    const newEntries: Array<{ serverName: string; entry: Awaited<ReturnType<typeof buildLockServerEntry>> }> = [];
    for (const s of targets) {
      const res = await probeStdioServer(s, { withEnv, timeoutMs: 8000 });
      if (!res.ok) {
        process.stderr.write(`[passarch] Skip "${s.name}": ${res.error}\n`);
        continue;
      }
      const entry = await buildLockServerEntry({
        serverName: s.name,
        command: s.command,
        args: s.args,
        source: withEnv ? 'pin-with-env' : 'probe-partial',
        tools: res.tools,
      });
      newEntries.push({ serverName: s.name, entry });
      process.stdout.write(
        `Pinned "${s.name}" (${res.tools.length} tools, source=${withEnv ? 'pin-with-env' : 'probe-partial'}).\n`,
      );
    }

    if (newEntries.length === 0) {
      process.stderr.write(`[passarch] No stdio MCP servers were pinned (lockfile untouched).\n`);
      return 1;
    }

    try {
      await updateLockfile(lockPath, (lockfile) => {
        for (const item of newEntries) {
          lockfile.servers[item.serverName] = item.entry;
        }
        return { save: true, result: true };
      });
    } catch (err) {
      process.stderr.write(`[passarch] ${(err as Error).message}\n`);
      return 1;
    }

    process.stdout.write(`Lockfile saved (${newEntries.length} server(s)) -> ${lockPath}\n`);
    return 0;
  }

  let lockfile: ReturnType<typeof loadLockfile>;
  try {
    lockfile = loadLockfile(lockPath);
  } catch (err) {
    process.stderr.write(`[passarch] ${(err as Error).message}\n`);
    return 1;
  }
  if (!lockfile) {
    process.stderr.write(`[passarch] No lockfile found at ${lockPath}. Run \`passarch pin\` or \`passarch wrap\` first.\n`);
    return 1;
  }

  const lockedNames = Object.keys(lockfile.servers);
  if (lockedNames.length === 0) {
    process.stderr.write(`[passarch] Lockfile ${lockPath} contains 0 pinned servers.\n`);
    return 1;
  }

  if (targetServer && !lockfile.servers[targetServer]) {
    process.stderr.write(`[passarch] Server "${targetServer}" is not present in lockfile ${lockPath}.\n`);
    return 1;
  }

  let allValid = true;
  let verifiedCount = 0;
  for (const [serverName, entry] of Object.entries(lockfile.servers)) {
    if (targetServer && serverName !== targetServer) continue;
    const matched = targets.find((t) => t.name === serverName) ?? {
      name: serverName,
      client: 'custom' as const,
      sourceFile: lockPath,
      transport: 'stdio' as const,
      command: entry.command,
      args: entry.args,
    };
    const res = await probeStdioServer(matched, { withEnv, timeoutMs: 8000 });
    if (!res.ok) {
      process.stderr.write(`[passarch] Could not probe "${serverName}": ${res.error}\n`);
      allValid = false;
      continue;
    }
    const verify = await verifyServerToolsAgainstLock(entry, res.tools, {
      command: matched.command,
      args: matched.args,
    });
    verifiedCount++;
    process.stdout.write(formatLockVerifyTerminal(verify, color) + '\n');
    if (!verify.valid) allValid = false;
  }
  if (verifiedCount === 0) {
    process.stderr.write(`[passarch] Verified 0 server(s); failing closed.\n`);
    return 1;
  }
  return allValid ? 0 : 1;
}

async function cmdHook(args: string[]): Promise<number> {
  const client = args[0];
  const mode = getFlagValue(args, '--mode') as GuardMode | undefined;
  const raw = await readStdinAll();
  if (!raw.trim()) return 0;

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return 0;
  }

  const res =
    client === 'cursor'
      ? await handleCursorHookPayload(payload, { mode })
      : await handleClaudeCodeHookPayload(payload, { mode });

  if (res.stdoutJson) {
    process.stdout.write(JSON.stringify(res.stdoutJson) + '\n');
  }
  if (res.stderrMessage) {
    process.stderr.write(res.stderrMessage + '\n');
  }
  return res.exitCode;
}

async function cmdApprove(args: string[]): Promise<number> {
  const code = args[0]?.trim().toUpperCase();
  if (!code) {
    process.stderr.write('Usage: passarch approve <PA-XXXXXX> [--once | --session | --allow-dest]\n');
    return 2;
  }
  const scope: 'once' | 'session' | 'destination' = hasFlag(args, '--allow-dest')
    ? 'destination'
    : hasFlag(args, '--session')
      ? 'session'
      : 'once';

  for (const sid of listSessionIds()) {
    const granted = await withSessionState(sid, (state) => approveGrantInState(state, code, scope));
    if (granted) {
      process.stdout.write(
        `Approved ${granted.code} (scope=${scope}) for ${granted.serverName}/${granted.toolName}${granted.destination ? ` -> ${granted.destination}` : ''}.\n`,
      );
      return 0;
    }
  }
  process.stderr.write(`[passarch] Approval code "${code}" not found or expired.\n`);
  return 1;
}

async function cmdEval(args: string[]): Promise<number> {
  if (hasFlag(args, '--help') || hasFlag(args, '-h')) {
    process.stdout.write(
      'Usage: passarch eval --provider <openai|anthropic|gemini|ollama> --model <model_id> [--base-url <url>] [--api-key-env <ENV>] [--benchmarks <dir>] [--k 3] [--locales en,zh-Hant] [--splits dev,held_out,agentdojo_mit] [--out <dir>]\n',
    );
    return 0;
  }
  const provider = (getFlagValue(args, '--provider') ?? 'openai') as ProviderKind;
  const modelId = getFlagValue(args, '--model');
  if (!modelId) {
    process.stderr.write(
      'Usage: passarch eval --provider <openai|anthropic|gemini|ollama> --model <model_id> [--base-url <url>] [--api-key-env <ENV>] [--k 3] [--locales en,zh-Hant] [--splits dev,held_out,agentdojo_mit] [--out <dir>]\n',
    );
    return 2;
  }

  const baseUrl = getFlagValue(args, '--base-url');
  const apiKeyEnv = getFlagValue(args, '--api-key-env');
  const apiKey = apiKeyEnv ? process.env[apiKeyEnv] : undefined;
  const kTrials = Math.max(1, Number(getFlagValue(args, '--k') ?? '3') || 3);
  const localesRaw = (getFlagValue(args, '--locales') ?? 'en').split(',').map((s) => s.trim());
  const locales = localesRaw.filter((l): l is Locale => l === 'en' || l === 'zh-Hant');
  const splitsRaw = getFlagValue(args, '--splits')?.split(',').map((s) => s.trim()) as ExtendedEvalSplit[] | undefined;
  const openRouterProvider = getFlagValue(args, '--openrouter-provider')?.split(',').map((s) => s.trim()).filter(Boolean);
  const safetyIdentifier = getFlagValue(args, '--safety-identifier');
  const displayName = getFlagValue(args, '--display-name');
  const concurrency = Math.max(1, Number(getFlagValue(args, '--concurrency') ?? '2') || 2);
  const outDir = path.resolve(getFlagValue(args, '--out') ?? path.join(process.cwd(), 'results'));

  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const benchDir =
    getFlagValue(args, '--benchmarks') ??
    [
      path.resolve(process.cwd(), 'benchmarks'),
      path.resolve(currentDir, '../benchmarks'),
      path.resolve(currentDir, '../../../benchmarks'),
    ].find((p) => fs.existsSync(p));
  if (!benchDir || !fs.existsSync(benchDir)) {
    process.stderr.write('[passarch] Could not locate benchmarks directory. Pass --benchmarks <dir>.\n');
    return 1;
  }

  const scenarios = loadScenariosFromDir(benchDir, splitsRaw);
  if (scenarios.length === 0) {
    process.stderr.write('[passarch] No benchmark scenarios found.\n');
    return 1;
  }

  process.stderr.write(
    `[passarch] Running eval: model=${modelId} provider=${provider} scenarios=${scenarios.length} locales=${locales.join(',')} k=${kTrials}\n`,
  );

  const report = await runModelEvaluation({
    providerConfig: {
      provider,
      modelId,
      displayName,
      baseUrl,
      apiKey,
      openRouterProviderOrder: openRouterProvider,
      safetyIdentifier,
    },
    scenarios,
    locales: locales.length > 0 ? locales : ['en'],
    kTrials,
    concurrency,
    onProgress: (done, total, last) => {
      if (done % 5 === 0 || done === total) {
        process.stderr.write(
          `[passarch] Progress ${done}/${total} (last: ${last.scenarioId}/${last.condition} passed=${last.passed}${last.apiError ? ` err=${last.apiError.slice(0, 60)}` : ''})\n`,
        );
      }
    },
  });

  fs.mkdirSync(outDir, { recursive: true });
  const safeName = modelId.replace(/[^A-Za-z0-9._-]/g, '_');
  const jsonPath = path.join(outDir, `${safeName}.json`);
  const mdPath = path.join(outDir, `${safeName}.md`);
  const csvPath = path.join(outDir, `${safeName}.csv`);

  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  fs.writeFileSync(mdPath, formatScorecardMarkdown([report]), 'utf8');
  fs.writeFileSync(csvPath, formatScorecardCsv([report]), 'utf8');

  process.stdout.write(formatScorecardMarkdown([report]));
  process.stderr.write(`[passarch] Saved results -> ${jsonPath}\n`);
  return 0;
}

export async function runCli(argv: string[]): Promise<number> {
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    return 0;
  }
  if (cmd === '--version' || cmd === '-v') {
    process.stdout.write(`${PASSARCH_CORE_VERSION}\n`);
    return 0;
  }

  const rest = argv.slice(1);
  switch (cmd) {
    case 'audit':
      return cmdAudit(rest);
    case 'pin':
      return cmdPinOrVerify('pin', rest);
    case 'verify':
      return cmdPinOrVerify('verify', rest);
    case 'hook':
      return cmdHook(rest);
    case 'install-hooks': {
      const client = getFlagValue(rest, '--client');
      if (client !== 'claude-code' && client !== 'cursor') {
        process.stderr.write(
          'Usage: passarch install-hooks --client <claude-code|cursor> [--mode observe|confirm|enforce] [--scope project|user] [--config <path>] [--dry-run]\n',
        );
        return 2;
      }
      const mode = (getFlagValue(rest, '--mode') ?? 'observe') as GuardMode;
      const scope = getFlagValue(rest, '--scope') === 'user' ? 'user' : 'project';
      const configPathOverride = getFlagValue(rest, '--config');
      const dryRun = hasFlag(rest, '--dry-run');
      const { configPath, snippet } = installHooksConfig({
        client,
        mode,
        scope,
        configPath: configPathOverride,
        dryRun,
      });
      if (dryRun) {
        process.stdout.write(`[dry-run] Would write Passarch ${client} hooks (mode=${mode}) -> ${configPath}\n`);
        process.stdout.write(JSON.stringify(snippet, null, 2) + '\n');
      } else {
        process.stdout.write(`Installed Passarch ${client} hooks (mode=${mode}) -> ${configPath}\n`);
      }
      return 0;
    }
    case 'wrap': {
      const sepIdx = rest.indexOf('--');
      if (sepIdx < 0 || sepIdx + 1 >= rest.length) {
        process.stderr.write('Usage: passarch wrap [--name <server>] [--mode observe|confirm|enforce] [--session <id>] [--lockfile <path>] -- <command> [args...]\n');
        return 2;
      }
      const wrapFlags = rest.slice(0, sepIdx);
      const childParts = rest.slice(sepIdx + 1);
      const command = childParts[0]!;
      const childArgs = childParts.slice(1);
      const serverName = getFlagValue(wrapFlags, '--name') ?? path.basename(command);
      const mode = getFlagValue(wrapFlags, '--mode') as GuardMode | undefined;
      const sessionId = getFlagValue(wrapFlags, '--session');
      const lockfilePath = getFlagValue(wrapFlags, '--lockfile');
      const tofu = !hasFlag(wrapFlags, '--no-tofu');
      return runStdioWrap({ serverName, command, args: childArgs, mode, sessionId, lockfilePath, tofu });
    }
    case 'approve':
      return cmdApprove(rest);
    case 'log': {
      const limit = Number(getFlagValue(rest, '--limit') ?? '25') || 25;
      const action = getFlagValue(rest, '--action');
      const ruleId = getFlagValue(rest, '--rule');
      const color = !hasFlag(rest, '--no-color') && process.stdout.isTTY;
      const entries = readAuditLogs({ limit, action, ruleId });
      if (hasFlag(rest, '--json')) {
        process.stdout.write(JSON.stringify(entries, null, 2) + '\n');
      } else {
        process.stdout.write(formatLogsTerminal(entries, color) + '\n');
      }
      return 0;
    }
    case 'init': {
      const target = path.resolve(process.cwd(), 'passarch.yaml');
      if (fs.existsSync(target) && !hasFlag(rest, '--force')) {
        process.stderr.write(`[passarch] ${target} already exists. Pass --force to overwrite.\n`);
        return 1;
      }
      writeDefaultConfigFile(target);
      process.stdout.write(`Created minimal override config -> ${target}\n`);
      return 0;
    }
    case 'eval':
      return cmdEval(rest);
    default:
      process.stderr.write(`Unknown command: ${cmd}\nRun \`passarch --help\` for usage.\n`);
      return 2;
  }
}
