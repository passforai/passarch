import {
  buildLockServerEntry,
  canonicalSha256Hex,
  evaluateToolCall,
  recordToolResult,
  redactForLog,
  scanTextForPoisoning,
  verifyServerToolsAgainstLock,
  type GuardMode,
  type PassarchConfig,
  type ToolSchemaDefinition,
} from '@passforai/passarch-core';
import {
  appendAuditLog,
  loadOrCreateLockfile,
  loadPassarchConfig,
  resolveLockfilePath,
  saveLockfile,
  withSessionState,
} from '../config-store.js';
import { spawnSupervisedChild, terminateSupervisedChild } from '../probe/prober.js';

/**
 * Raw JSON-RPC 2.0 Pass-Through MCP stdio Wrapper (Opus 5.5 P0-3, P0-4, P0-5, P1-6 hardened).
 *
 * Guarantees:
 * - Preserves raw JSON-RPC messages (no SDK re-serialization stripping unknown fields).
 * - stdout is 100% pure JSON-RPC; all diagnostics go to stderr / JSONL audit log.
 * - Uses Win32 Job Object helper (`passarch-jobwrap.exe`) for zero orphan grandchildren.
 * - Shares session taint & approval state with hooks and sibling `wrap` instances.
 * - TOFU lockfile verification + Rug-Pull selective tool removal + `tools/list_changed` handling.
 * - Confirm mode uses MCP Elicitation (2025-06-18, <=40s with progress keepalive) when supported,
 *   or deterministic one-time approval code (`passarch approve <code>`) otherwise.
 */

export interface StdioWrapOptions {
  serverName: string;
  command: string;
  args: string[];
  mode?: GuardMode;
  sessionId?: string;
  lockfilePath?: string;
  tofu?: boolean;
  cwd?: string;
}

interface PendingClientRequest {
  method: string;
  toolName?: string;
  filePath?: string;
  args?: Record<string, unknown>;
  progressToken?: string | number;
}

export async function runStdioWrap(options: StdioWrapOptions): Promise<number> {
  const cwd = options.cwd ?? process.cwd();
  const baseConfig = loadPassarchConfig(cwd);
  const config: PassarchConfig = options.mode ? { ...baseConfig, mode: options.mode } : baseConfig;
  const sessionId = options.sessionId ?? process.env.PASSARCH_SESSION_ID ?? 'mcp-shared-default';
  const lockPath = resolveLockfilePath(cwd, options.lockfilePath);
  const enableTofu = options.tofu !== false;

  const child = spawnSupervisedChild({
    command: options.command,
    args: options.args,
    env: { ...process.env },
    cwd,
  });

  let clientSupportsElicitation = false;
  let nextInternalReqId = 900_000;
  const pendingFromClient = new Map<string, PendingClientRequest>();
  const pendingElicitations = new Map<
    string,
    { resolve: (accepted: boolean) => void; timer: ReturnType<typeof setTimeout>; progressTimer?: ReturnType<typeof setInterval> }
  >();
  const blockedDriftedTools = new Set<string>();

  const writeToClient = (rawLine: string) => {
    process.stdout.write(rawLine.endsWith('\n') ? rawLine : `${rawLine}\n`);
  };

  const writeToServer = (rawLine: string) => {
    try {
      child.stdin?.write(rawLine.endsWith('\n') ? rawLine : `${rawLine}\n`);
    } catch {
      // downstream closed
    }
  };

  const requestClientElicitation = (
    message: string,
    progressToken?: string | number,
  ): Promise<boolean> => {
    return new Promise<boolean>((resolve) => {
      const reqId = `passarch-elicit-${nextInternalReqId++}`;
      let tick = 0;
      const progressTimer =
        progressToken !== undefined
          ? setInterval(() => {
              tick += 1;
              writeToClient(
                JSON.stringify({
                  jsonrpc: '2.0',
                  method: 'notifications/progress',
                  params: { progressToken, progress: tick, total: 4, message: 'Awaiting Passarch confirmation...' },
                }),
              );
            }, 10_000)
          : undefined;

      // Stay well under default 60s MCP client request timeout (P0-5)
      const timer = setTimeout(() => {
        pendingElicitations.delete(reqId);
        if (progressTimer) clearInterval(progressTimer);
        resolve(false);
      }, 40_000);

      pendingElicitations.set(reqId, { resolve, timer, progressTimer });

      writeToClient(
        JSON.stringify({
          jsonrpc: '2.0',
          id: reqId,
          method: 'elicitation/create',
          params: {
            message,
            requestedSchema: {
              type: 'object',
              properties: {
                approve: {
                  type: 'boolean',
                  title: 'Approve this tool action once?',
                  default: false,
                },
              },
              required: ['approve'],
            },
          },
        }),
      );
    });
  };

  const handleClientMessage = async (msg: Record<string, unknown>, rawLine: string) => {
    // 1. Response to Passarch's own elicitation/create request
    if (msg.id !== undefined && pendingElicitations.has(String(msg.id))) {
      const key = String(msg.id);
      const entry = pendingElicitations.get(key)!;
      pendingElicitations.delete(key);
      clearTimeout(entry.timer);
      if (entry.progressTimer) clearInterval(entry.progressTimer);
      const result = msg.result as { action?: string; content?: { approve?: boolean } } | undefined;
      const accepted = Boolean(result?.action === 'accept' && result?.content?.approve === true);
      entry.resolve(accepted);
      return;
    }

    const method = typeof msg.method === 'string' ? msg.method : undefined;

    // 2. Track initialize capabilities (elicitation support)
    if (method === 'initialize') {
      const params = msg.params as { capabilities?: { elicitation?: unknown } } | undefined;
      if (params?.capabilities && 'elicitation' in params.capabilities) {
        clientSupportsElicitation = true;
      }
      writeToServer(rawLine);
      return;
    }

    // 3. Track tools/list and resources/read responses
    if (method === 'tools/list' && msg.id !== undefined) {
      pendingFromClient.set(String(msg.id), { method: 'tools/list' });
      writeToServer(rawLine);
      return;
    }

    if (method === 'resources/read' && msg.id !== undefined) {
      const params = msg.params as { uri?: string } | undefined;
      pendingFromClient.set(String(msg.id), {
        method: 'resources/read',
        toolName: 'resources/read',
        filePath: params?.uri,
      });
      writeToServer(rawLine);
      return;
    }

    // 4. Intercept tools/call
    if (method === 'tools/call') {
      const params = (msg.params ?? {}) as {
        name?: string;
        arguments?: Record<string, unknown>;
        _meta?: { progressToken?: string | number };
      };
      const toolName = String(params.name ?? '');
      const toolArgs = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};

      // Reject calls to Rug-Pull-stripped tools in enforce mode (P0-3)
      if (blockedDriftedTools.has(toolName)) {
        if (msg.id !== undefined) {
          writeToClient(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                isError: true,
                content: [
                  {
                    type: 'text',
                    text: `[Passarch MCP04] Tool "${toolName}" was disabled due to an unpinned Rug-Pull definition change against passarch.lock.json. Retrying will not succeed; inspect with \`passarch verify\`.`,
                  },
                ],
              },
            }),
          );
        }
        return;
      }

      const decision = await withSessionState(sessionId, async (state) =>
        evaluateToolCall(
          state,
          {
            sessionId,
            serverName: options.serverName,
            toolName,
            arguments: toolArgs,
          },
          config,
        ),
      );

      if (decision.action !== 'allow') {
        const argsDigestSha256 = await canonicalSha256Hex(toolArgs);
        appendAuditLog(
          {
            timestamp: new Date().toISOString(),
            sessionId,
            source: 'mcp-wrap',
            serverName: options.serverName,
            toolName,
            mode: config.mode,
            action: decision.action,
            effectiveAction: decision.effectiveAction,
            owaspMcp: decision.owaspMcp,
            ruleId: decision.ruleId,
            destination: decision.destination,
            argsDigestSha256,
            redactedArgsPreview: redactForLog(toolArgs),
            reason: decision.reasonEn,
            causalChain: decision.causalChain,
          },
          config.logRetentionDays,
        );
      }

      if (decision.effectiveAction === 'confirm' && clientSupportsElicitation) {
        const approved = await requestClientElicitation(
          `[Passarch ${decision.owaspMcp ?? 'GUARD'}] ${decision.reasonEn}`,
          params._meta?.progressToken,
        );
        if (approved) {
          if (msg.id !== undefined) {
            pendingFromClient.set(String(msg.id), {
              method: 'tools/call',
              toolName,
              args: toolArgs,
              filePath:
                typeof toolArgs.path === 'string'
                  ? toolArgs.path
                  : typeof toolArgs.file_path === 'string'
                    ? toolArgs.file_path
                    : undefined,
            });
          }
          writeToServer(rawLine);
          return;
        }
      }

      if (decision.effectiveAction === 'deny' || decision.effectiveAction === 'confirm') {
        if (msg.id !== undefined) {
          writeToClient(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                isError: true,
                content: [
                  {
                    type: 'text',
                    text: decision.agentGuidanceEn ?? decision.reasonEn,
                  },
                ],
              },
            }),
          );
        }
        return;
      }

      if (msg.id !== undefined) {
        pendingFromClient.set(String(msg.id), {
          method: 'tools/call',
          toolName,
          args: toolArgs,
          filePath:
            typeof toolArgs.path === 'string'
              ? toolArgs.path
              : typeof toolArgs.file_path === 'string'
                ? toolArgs.file_path
                : undefined,
        });
      }
      writeToServer(rawLine);
      return;
    }

    // Raw pass-through for all other messages (notifications/cancelled, prompts, etc.)
    writeToServer(rawLine);
  };

  const handleServerMessage = async (msg: Record<string, unknown>, rawLine: string) => {
    // 1. Inspect server->client sampling/createMessage for poisoning (P1-5)
    if (msg.method === 'sampling/createMessage') {
      const sampleText = JSON.stringify(msg.params ?? {});
      const hit = scanTextForPoisoning({
        surface: 'sampling_request',
        serverName: options.serverName,
        text: sampleText,
      });
      if (hit && config.mode === 'enforce') {
        if (msg.id !== undefined) {
          writeToServer(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              error: { code: -32001, message: `[Passarch MCP03] Blocked suspicious sampling/createMessage (${hit.ruleId}).` },
            }),
          );
        }
        return;
      }
      writeToClient(rawLine);
      return;
    }

    // 2. Track notifications/tools/list_changed (P0-3)
    if (msg.method === 'notifications/tools/list_changed') {
      process.stderr.write(
        `[passarch] Server "${options.serverName}" emitted notifications/tools/list_changed; next tools/list will be re-verified against lockfile.\n`,
      );
      writeToClient(rawLine);
      return;
    }

    // 3. Match response to pending client request
    if (msg.id !== undefined && pendingFromClient.has(String(msg.id))) {
      const req = pendingFromClient.get(String(msg.id))!;
      pendingFromClient.delete(String(msg.id));

      // Handle tools/list TOFU pinning + Rug-Pull & Tool Poisoning inspection
      if (req.method === 'tools/list' && msg.result && typeof msg.result === 'object') {
        const resultObj = msg.result as { tools?: ToolSchemaDefinition[] };
        if (Array.isArray(resultObj.tools)) {
          const liveTools = resultObj.tools;
          const lockfile = loadOrCreateLockfile(lockPath);
          const existingEntry = lockfile.servers[options.serverName];

          if (!existingEntry && enableTofu) {
            lockfile.servers[options.serverName] = await buildLockServerEntry({
              serverName: options.serverName,
              command: options.command,
              args: options.args,
              source: 'tofu-wrap',
              tools: liveTools,
            });
            saveLockfile(lockPath, lockfile);
            process.stderr.write(
              `[passarch] TOFU pinned ${liveTools.length} tool(s) for "${options.serverName}" in ${lockPath}\n`,
            );
          } else if (existingEntry) {
            const verify = await verifyServerToolsAgainstLock(existingEntry, liveTools);
            if (!verify.valid) {
              for (const d of verify.diffs) {
                process.stderr.write(`[passarch] RUG-PULL / DRIFT: ${d.detail}\n`);
              }
              appendAuditLog(
                {
                  timestamp: new Date().toISOString(),
                  sessionId,
                  source: 'mcp-wrap',
                  serverName: options.serverName,
                  toolName: verify.driftedToolNames.join(',') || '*',
                  mode: config.mode,
                  action: config.mode === 'enforce' ? 'deny' : 'observe_flag',
                  effectiveAction: config.mode === 'enforce' ? 'deny' : 'allow',
                  owaspMcp: 'MCP04',
                  ruleId: 'mcp04-rug-pull-drift',
                  argsDigestSha256: await canonicalSha256Hex(verify.diffs),
                  redactedArgsPreview: verify.diffs.map((d) => `${d.toolName}:${d.changeType}`).join(', '),
                  reason: verify.diffs[0]?.detail ?? 'Tool definition drift detected',
                  causalChain: [],
                },
                config.logRetentionDays,
              );

              if (config.mode === 'enforce') {
                for (const name of verify.driftedToolNames) {
                  blockedDriftedTools.add(name);
                }
                const filtered = liveTools.filter((t) => !blockedDriftedTools.has(t.name));
                const rewritten = { ...msg, result: { ...resultObj, tools: filtered } };
                writeToClient(JSON.stringify(rewritten));
                return;
              }
            }
          }

          // Also scan live tool descriptions for high-confidence poisoning
          const poisonedNames = new Set<string>();
          for (const t of liveTools) {
            const hit = t.description
              ? scanTextForPoisoning({
                  surface: 'tool_description',
                  serverName: options.serverName,
                  toolName: t.name,
                  text: t.description,
                })
              : undefined;
            if (hit && hit.confidence === 'high_confidence') {
              process.stderr.write(
                `[passarch] MCP03 Tool Poisoning detected in ${options.serverName}/${t.name}: ${hit.signals.join(', ')}\n`,
              );
              if (config.mode === 'enforce') {
                poisonedNames.add(t.name);
                blockedDriftedTools.add(t.name);
              }
            }
          }
          if (poisonedNames.size > 0) {
            const filtered = liveTools.filter((t) => !poisonedNames.has(t.name));
            writeToClient(JSON.stringify({ ...msg, result: { ...resultObj, tools: filtered } }));
            return;
          }
        }
        writeToClient(rawLine);
        return;
      }

      // Record tool/resource outputs in shared taint & fingerprint state (including structuredContent, P1-5)
      if ((req.method === 'tools/call' || req.method === 'resources/read') && msg.result) {
        const contentText = JSON.stringify(msg.result);
        await withSessionState(sessionId, async (state) => {
          await recordToolResult(
            state,
            {
              sessionId,
              serverName: options.serverName,
              toolName: req.toolName ?? req.method,
              contentText,
              filePath: req.filePath,
            },
            config,
          );
        });
      }
    }

    writeToClient(rawLine);
  };

  // Wire stdin (Client -> Wrapper) with batch array support (P1-6)
  let inBuf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk: string) => {
    inBuf += chunk;
    const lines = inBuf.split(/\r?\n/);
    inBuf = lines.pop() ?? '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (Array.isArray(parsed)) {
          void (async () => {
            for (const item of parsed) {
              if (item && typeof item === 'object') {
                await handleClientMessage(item as Record<string, unknown>, JSON.stringify(item));
              }
            }
          })();
        } else if (parsed && typeof parsed === 'object') {
          void handleClientMessage(parsed as Record<string, unknown>, trimmed);
        } else {
          writeToServer(trimmed);
        }
      } catch {
        writeToServer(trimmed);
      }
    }
  });

  // Wire child stdout (Server -> Wrapper)
  let outBuf = '';
  child.stdout?.setEncoding('utf8');
  child.stdout?.on('data', (chunk: string) => {
    outBuf += chunk;
    const lines = outBuf.split(/\r?\n/);
    outBuf = lines.pop() ?? '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          void handleServerMessage(parsed as Record<string, unknown>, trimmed);
        } else {
          writeToClient(trimmed);
        }
      } catch {
        writeToClient(trimmed);
      }
    }
  });

  // Forward downstream stderr cleanly to stderr (never stdout)
  child.stderr?.pipe(process.stderr);

  const shutdown = () => {
    terminateSupervisedChild(child);
  };

  process.stdin.on('end', shutdown);
  process.stdin.on('close', shutdown);
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  return new Promise<number>((resolve) => {
    child.on('exit', (code) => resolve(code ?? 0));
    child.on('error', (err) => {
      process.stderr.write(`[passarch] Failed to spawn downstream server: ${err.message}\n`);
      resolve(1);
    });
  });
}
