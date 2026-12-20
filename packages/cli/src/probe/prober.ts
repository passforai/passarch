import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ParsedMcpServer, ToolSchemaDefinition } from '@passforai/passarch-core';
import { resolveSpawnCommand } from '../discovery/clients.js';

/**
 * Isolated Level 1 MCP Prober (honest disclosure: strips sensitive env vars, NOT an OS sandbox).
 * Sends ONLY `initialize` + `notifications/initialized` + `tools/list`; never invokes `tools/call`.
 */

const MINIMAL_SAFE_ENV_KEYS = new Set([
  'PATH',
  'PATHEXT',
  'SYSTEMROOT',
  'COMSPEC',
  'WINDIR',
  'TEMP',
  'TMP',
  'HOME',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'LOCALAPPDATA',
  'APPDATA',
  'NODE_OPTIONS',
  'LANG',
  'LC_ALL',
  'TERM',
]);

export function buildStrippedEnv(includeServerEnv?: Record<string, string>, keepFullEnv = false): NodeJS.ProcessEnv {
  if (keepFullEnv) {
    return { ...process.env, ...(includeServerEnv ?? {}) };
  }
  const safe: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (MINIMAL_SAFE_ENV_KEYS.has(k.toUpperCase())) {
      safe[k] = v;
    }
  }
  return safe;
}

export function getWinJobWrapBinaryPath(): string | undefined {
  if (process.platform !== 'win32') return undefined;
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(currentDir, '../bin/passarch-jobwrap.exe'),
    path.resolve(currentDir, '../../bin/passarch-jobwrap.exe'),
  ];
  return candidates.find((p) => fs.existsSync(p));
}

export function spawnSupervisedChild(params: {
  command: string;
  args: string[];
  env: NodeJS.ProcessEnv;
  cwd?: string;
}): ChildProcess {
  const resolved = resolveSpawnCommand(params.command, params.args);
  const jobWrap = getWinJobWrapBinaryPath();

  if (process.platform === 'win32' && jobWrap) {
    return spawn(jobWrap, ['--', resolved.file, ...resolved.args], {
      cwd: params.cwd,
      env: { ...params.env, PASSARCH_PARENT_PID: String(process.pid) },
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsVerbatimArguments: resolved.isBatchWrapper,
      windowsHide: true,
    });
  }

  return spawn(resolved.file, resolved.args, {
    cwd: params.cwd,
    env: params.env,
    stdio: ['pipe', 'pipe', 'pipe'],
    detached: process.platform !== 'win32',
    windowsVerbatimArguments: resolved.isBatchWrapper,
    windowsHide: true,
  });
}

export function terminateSupervisedChild(child: ChildProcess): void {
  if (!child.pid) return;
  try {
    if (process.platform === 'win32') {
      child.kill('SIGKILL');
    } else {
      try {
        process.kill(-child.pid, 'SIGTERM');
      } catch {
        child.kill('SIGTERM');
      }
    }
  } catch {
    // already exited
  }
}

export interface ProbeResult {
  serverName: string;
  ok: boolean;
  tools: ToolSchemaDefinition[];
  error?: string;
  partialEnvWarning: boolean;
}

export async function probeStdioServer(
  server: ParsedMcpServer,
  options?: { timeoutMs?: number; withEnv?: boolean },
): Promise<ProbeResult> {
  if (server.transport !== 'stdio' || !server.command) {
    return {
      serverName: server.name,
      ok: false,
      tools: [],
      error: 'Only stdio servers are probed in v1.0.',
      partialEnvWarning: false,
    };
  }

  const timeoutMs = options?.timeoutMs ?? 6000;
  const env = buildStrippedEnv(server.env, Boolean(options?.withEnv));

  return new Promise<ProbeResult>((resolve) => {
    let settled = false;
    let buffer = '';
    const child = spawnSupervisedChild({
      command: server.command!,
      args: server.args ?? [],
      env,
    });

    const finish = (res: ProbeResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      terminateSupervisedChild(child);
      resolve(res);
    };

    const timer = setTimeout(() => {
      finish({
        serverName: server.name,
        ok: false,
        tools: [],
        error: `Probe timed out after ${timeoutMs}ms (server may require credentials or longer startup).`,
        partialEnvWarning: !options?.withEnv,
      });
    }, timeoutMs);

    child.on('error', (err) => {
      finish({
        serverName: server.name,
        ok: false,
        tools: [],
        error: err.message,
        partialEnvWarning: !options?.withEnv,
      });
    });

    child.on('exit', (code) => {
      if (!settled) {
        finish({
          serverName: server.name,
          ok: false,
          tools: [],
          error: `Server exited with code ${code} before returning tools/list${!options?.withEnv ? ' (likely requires stripped API credentials)' : ''}.`,
          partialEnvWarning: !options?.withEnv,
        });
      }
    });

    const sendMsg = (obj: Record<string, unknown>) => {
      try {
        child.stdin?.write(JSON.stringify(obj) + '\n');
      } catch {
        // ignore broken pipe
      }
    };

    let nextReqId = 2;
    let activeListReqId = -1;
    const collectedTools: ToolSchemaDefinition[] = [];
    const seenCursors = new Set<string>();
    const MAX_PAGES = 50;
    let pageCount = 0;

    child.stdout?.setEncoding('utf8');
    child.stdout?.on('data', (chunk: string) => {
      buffer += chunk;
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('{')) continue;
        try {
          const msg = JSON.parse(trimmed) as {
            id?: number;
            result?: { tools?: ToolSchemaDefinition[]; nextCursor?: unknown };
            error?: { message?: string };
          };
          if (msg.id === 1 && msg.result) {
            sendMsg({ jsonrpc: '2.0', method: 'notifications/initialized' });
            activeListReqId = nextReqId++;
            sendMsg({ jsonrpc: '2.0', id: activeListReqId, method: 'tools/list', params: {} });
          } else if (msg.id === activeListReqId) {
            if (msg.error) {
              finish({
                serverName: server.name,
                ok: false,
                tools: [],
                error: msg.error.message ?? 'tools/list returned error',
                partialEnvWarning: !options?.withEnv,
              });
            } else {
              const rawTools = Array.isArray(msg.result?.tools) ? msg.result.tools : [];
              for (const t of rawTools) {
                collectedTools.push({
                  name: String(t.name),
                  description: typeof t.description === 'string' ? t.description : undefined,
                  inputSchema:
                    t.inputSchema && typeof t.inputSchema === 'object'
                      ? (t.inputSchema as Record<string, unknown>)
                      : undefined,
                });
              }
              pageCount++;
              const nextCursor =
                typeof msg.result?.nextCursor === 'string' && msg.result.nextCursor.length > 0
                  ? msg.result.nextCursor
                  : undefined;
              if (nextCursor && !seenCursors.has(nextCursor) && pageCount < MAX_PAGES) {
                seenCursors.add(nextCursor);
                activeListReqId = nextReqId++;
                sendMsg({ jsonrpc: '2.0', id: activeListReqId, method: 'tools/list', params: { cursor: nextCursor } });
              } else {
                finish({
                  serverName: server.name,
                  ok: true,
                  tools: collectedTools,
                  partialEnvWarning: !options?.withEnv,
                });
              }
            }
          }
        } catch {
          // ignore non-JSON stdout noise
        }
      }
    });

    sendMsg({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-06-18',
        capabilities: {},
        clientInfo: { name: 'passarch-probe', version: '1.0.0' },
      },
    });
  });
}
