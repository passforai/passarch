import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  parseMcpConfigText,
  type ClientKind,
  type ConfigParseIssue,
  type ConfigParseStatus,
  type ParsedMcpServer,
  type RulesFileInput,
  type UncoveredItem,
} from '@passforai/passarch-core';

export interface DiscoveredEnvironment {
  servers: ParsedMcpServer[];
  clientsScanned: ClientKind[];
  configFilesRead: string[];
  rulesFiles: RulesFileInput[];
  usesVsCodeInputVars: boolean;
  extraUncovered: UncoveredItem[];
  parseErrors: ConfigParseIssue[];
  parseStatus: ConfigParseStatus;
}

interface CandidateConfig {
  client: ClientKind;
  filePath: string;
}

function getPlatformConfigCandidates(cwd: string, ciMode: boolean): CandidateConfig[] {
  const candidates: CandidateConfig[] = [
    // Repo-committed MCP configs (scanned in both local and --ci modes)
    { client: 'claude-code', filePath: path.join(cwd, '.mcp.json') },
    { client: 'vscode', filePath: path.join(cwd, '.vscode', 'mcp.json') },
    { client: 'cursor', filePath: path.join(cwd, '.cursor', 'mcp.json') },
  ];

  if (ciMode) return candidates;

  const home = os.homedir();
  const appData = process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming');

  if (process.platform === 'win32') {
    candidates.push(
      { client: 'claude-desktop', filePath: path.join(appData, 'Claude', 'claude_desktop_config.json') },
      { client: 'claude-code', filePath: path.join(home, '.claude.json') },
      { client: 'cursor', filePath: path.join(home, '.cursor', 'mcp.json') },
      { client: 'codex', filePath: path.join(home, '.codex', 'config.toml') },
      { client: 'vscode', filePath: path.join(appData, 'Code', 'User', 'mcp.json') },
      { client: 'vscode', filePath: path.join(appData, 'Code', 'User', 'settings.json') },
      { client: 'windsurf', filePath: path.join(home, '.codeium', 'windsurf', 'mcp_config.json') },
    );
  } else if (process.platform === 'darwin') {
    const appSupport = path.join(home, 'Library', 'Application Support');
    candidates.push(
      { client: 'claude-desktop', filePath: path.join(appSupport, 'Claude', 'claude_desktop_config.json') },
      { client: 'claude-code', filePath: path.join(home, '.claude.json') },
      { client: 'cursor', filePath: path.join(home, '.cursor', 'mcp.json') },
      { client: 'codex', filePath: path.join(home, '.codex', 'config.toml') },
      { client: 'vscode', filePath: path.join(appSupport, 'Code', 'User', 'mcp.json') },
      { client: 'vscode', filePath: path.join(appSupport, 'Code', 'User', 'settings.json') },
      { client: 'windsurf', filePath: path.join(home, '.codeium', 'windsurf', 'mcp_config.json') },
    );
  } else {
    const xdgConfig = process.env.XDG_CONFIG_HOME ?? path.join(home, '.config');
    candidates.push(
      { client: 'claude-desktop', filePath: path.join(xdgConfig, 'Claude', 'claude_desktop_config.json') },
      { client: 'claude-code', filePath: path.join(home, '.claude.json') },
      { client: 'cursor', filePath: path.join(home, '.cursor', 'mcp.json') },
      { client: 'codex', filePath: path.join(home, '.codex', 'config.toml') },
      { client: 'vscode', filePath: path.join(xdgConfig, 'Code', 'User', 'mcp.json') },
      { client: 'vscode', filePath: path.join(xdgConfig, 'Code', 'User', 'settings.json') },
      { client: 'windsurf', filePath: path.join(home, '.codeium', 'windsurf', 'mcp_config.json') },
    );
  }

  return candidates;
}

function discoverRulesFiles(cwd: string): RulesFileInput[] {
  const candidates = [
    path.join(cwd, 'CLAUDE.md'),
    path.join(cwd, '.claude', 'CLAUDE.md'),
    path.join(cwd, 'AGENTS.md'),
    path.join(cwd, '.cursorrules'),
    path.join(cwd, '.github', 'copilot-instructions.md'),
  ];
  const out: RulesFileInput[] = [];
  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    try {
      const stat = fs.statSync(file);
      if (stat.isFile() && stat.size <= 512 * 1024) {
        out.push({ file, content: fs.readFileSync(file, 'utf8') });
      }
    } catch {
      // skip unreadable file
    }
  }
  return out;
}

export function discoverMcpEnvironment(options: {
  cwd?: string;
  explicitConfig?: string;
  ciMode?: boolean;
  includeRules?: boolean;
}): DiscoveredEnvironment {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const servers: ParsedMcpServer[] = [];
  const clientSet = new Set<ClientKind>();
  const configFilesRead: string[] = [];
  const extraUncovered: UncoveredItem[] = [];
  const parseErrors: ConfigParseIssue[] = [];
  let usesVsCodeInputVars = false;

  const candidates: CandidateConfig[] = options.explicitConfig
    ? [{ client: 'custom', filePath: path.resolve(options.explicitConfig) }]
    : getPlatformConfigCandidates(cwd, Boolean(options.ciMode));

  if (options.explicitConfig) {
    const resolvedExplicit = path.resolve(options.explicitConfig);
    if (!fs.existsSync(resolvedExplicit)) {
      parseErrors.push({
        file: resolvedExplicit,
        messageEn: `Explicit config file does not exist: ${resolvedExplicit}`,
        messageZh: `指定的設定檔不存在：${resolvedExplicit}`,
      });
    }
  }

  const seenFiles = new Set<string>();
  for (const cand of candidates) {
    const resolved = path.resolve(cand.filePath);
    if (seenFiles.has(resolved) || !fs.existsSync(resolved)) continue;
    seenFiles.add(resolved);

    try {
      const raw = fs.readFileSync(resolved, 'utf8');
      const parsed = parseMcpConfigText(raw, resolved, cand.client);
      if (parsed.usesVsCodeInputVars) usesVsCodeInputVars = true;
      if (parsed.errors.length > 0) {
        parseErrors.push(...parsed.errors);
      }
      if (parsed.servers.length > 0 || parsed.errors.length > 0 || options.explicitConfig) {
        configFilesRead.push(resolved);
        clientSet.add(cand.client);
        servers.push(...parsed.servers);
      }
    } catch (err) {
      parseErrors.push({
        file: resolved,
        messageEn: `Could not read config file ${resolved}: ${(err as Error).message}`,
        messageZh: `無法讀取設定檔 ${resolved}：${(err as Error).message}`,
      });
      extraUncovered.push({
        category: 'unreadable-config',
        reasonEn: `Could not read config file: ${resolved}`,
        reasonZh: `無法讀取設定檔：${resolved}`,
      });
    }
  }

  const rulesFiles = options.includeRules === false ? [] : discoverRulesFiles(cwd);

  if (options.ciMode) {
    extraUncovered.push({
      category: 'ci-mode-scope',
      reasonEn:
        'Running in --ci mode: only repository-committed MCP configs (.mcp.json, .vscode/mcp.json, .cursor/mcp.json) and AI rules files were scanned.',
      reasonZh:
        '目前為 --ci 模式：僅掃描儲存庫內提交的 MCP 設定檔（.mcp.json、.vscode/mcp.json、.cursor/mcp.json）與 AI Rules 檔案。',
    });
  }

  const parseStatus: ConfigParseStatus =
    parseErrors.length > 0
      ? servers.length > 0
        ? 'partial'
        : 'invalid'
      : servers.length > 0 || rulesFiles.length > 0
        ? 'ok'
        : 'empty';

  return {
    servers,
    clientsScanned: [...clientSet],
    configFilesRead,
    rulesFiles,
    usesVsCodeInputVars,
    extraUncovered,
    parseErrors,
    parseStatus,
  };
}

/**
 * Windows CVE-2024-27980 safe executable resolver (cross-spawn style):
 * Resolves .cmd / .bat wrappers on PATH so we avoid arbitrary `shell: true` injection
 * while still supporting `npx`, `npm`, `pnpm`, etc.
 */
export function resolveSpawnCommand(
  command: string,
  args: string[],
): { file: string; args: string[]; isBatchWrapper: boolean } {
  if (process.platform !== 'win32') {
    return { file: command, args, isBatchWrapper: false };
  }

  const pathDirs = (process.env.PATH ?? '').split(path.delimiter).filter(Boolean);
  const hasExt = /\.[a-z0-9]+$/i.test(command);
  const exts = hasExt ? [''] : ['.exe', '.cmd', '.bat'];

  let resolvedPath = command;
  if (path.isAbsolute(command) || command.includes('\\') || command.includes('/')) {
    for (const ext of exts) {
      const candidate = `${command}${ext}`;
      if (fs.existsSync(candidate)) {
        resolvedPath = candidate;
        break;
      }
    }
  } else {
    outer: for (const dir of pathDirs) {
      for (const ext of exts) {
        const candidate = path.join(dir, `${command}${ext}`);
        if (fs.existsSync(candidate)) {
          resolvedPath = candidate;
          break outer;
        }
      }
    }
  }

  if (/\.(cmd|bat)$/i.test(resolvedPath)) {
    const comspec = process.env.ComSpec ?? 'C:\\Windows\\System32\\cmd.exe';
    // Escape cmd.exe metacharacters safely in each arg
    const safeArgs = [resolvedPath, ...args].map((a) => quoteForCmd(a));
    return {
      file: comspec,
      args: ['/d', '/s', '/c', `"${safeArgs.join(' ')}"`],
      isBatchWrapper: true,
    };
  }

  return { file: resolvedPath, args, isBatchWrapper: false };
}

function quoteForCmd(arg: string): string {
  if (/^[A-Za-z0-9_./:@\\=-]+$/.test(arg)) return arg;
  const escaped = arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1');
  return `"${escaped}"`;
}

export function buildWindowsCommandLine(file: string, args: string[]): string {
  const quoteWin = (s: string) => {
    if (s.length > 0 && !/[\s"&|<>^()]/.test(s)) return s;
    return `"${s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;
  };
  return [quoteWin(file), ...args.map(quoteWin)].join(' ');
}
