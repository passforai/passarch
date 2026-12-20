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
  loadLockfile,
  loadPassarchConfig,
  MalformedLockfileError,
  resolveLockfilePath,
  updateLockfile,
  withSessionState,
} from '../config-store.js';
import { spawnSupervisedChild, terminateSupervisedChild } from '../probe/prober.js';

/**
 * Raw JSON-RPC 2.0 Pass-Through MCP stdio Wrapper (Opus 5.5 + Codex QA hardened).
 *
 * Guarantees:
 * - Preserves raw JSON-RPC 2.0 single & batch messages (no SDK re-serialization stripping fields).
 * - stdout is 100% pure JSON-RPC; all diagnostics go to stderr / JSONL audit log.
 * - Uses Win32 Job Object helper (`passarch-jobwrap.exe`) for zero orphan grandchildren.
 * - Shares session taint & approval state with hooks and sibling `wrap` instances via locked store.
 * - Full MCP `tools/list` pagination (`nextCursor`) aware TOFU lockfile & Rug-Pull verification.
 * - Clean wrapper teardown when downstream process exits (unrefs/pauses stdin, clears timers).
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
  hasCursor?: boolean;
  toolName?: string;
  filePath?: string;
  args?: Record<string, unknown>;
  progressToken?: string | number;
}

interface ClientItemOutcome {
  forward?: Record<string, unknown>;
  rawForward?: string;
  localResponse?: Record<string, unknown>;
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
  const pendingBatchExtras = new Map<string, Record<string, unknown>[]>();
  const pendingElicitations = new Map<
    string,
    { resolve: (accepted: boolean) => void; timer: ReturnType<typeof setTimeout>; progressTimer?: ReturnType<typeof setInterval> }
  >();
  const blockedDriftedTools = new Set<string>();
  let paginatedToolsAccum: ToolSchemaDefinition[] = [];
  let inFlightMessages = Promise.resolve();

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

  const processClientMessage = async (msg: Record<string, unknown>, rawLine: string): Promise<ClientItemOutcome> => {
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
      return {};
    }

    const method = typeof msg.method === 'string' ? msg.method : undefined;

    // 2. Track initialize capabilities (elicitation support)
    if (method === 'initialize') {
      const params = msg.params as { capabilities?: { elicitation?: unknown } } | undefined;
      if (params?.capabilities && 'elicitation' in params.capabilities) {
        clientSupportsElicitation = true;
      }
      return { forward: msg, rawForward: rawLine };
    }

    // 3. Track tools/list (with pagination cursor awareness) and resources/read responses
    if (method === 'tools/list' && msg.id !== undefined) {
      const params = msg.params as { cursor?: unknown } | undefined;
      const hasCursor = typeof params?.cursor === 'string' && params.cursor.length > 0;
      pendingFromClient.set(String(msg.id), { method: 'tools/list', hasCursor });
      return { forward: msg, rawForward: rawLine };
    }

    if (method === 'resources/read' && msg.id !== undefined) {
      const params = msg.params as { uri?: string } | undefined;
      pendingFromClient.set(String(msg.id), {
        method: 'resources/read',
        toolName: 'resources/read',
        filePath: params?.uri,
      });
      return { forward: msg, rawForward: rawLine };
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
          return {
            localResponse: {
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
            },
          };
        }
        return {};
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
          return { forward: msg, rawForward: rawLine };
        }
      }

      if (decision.effectiveAction === 'deny' || decision.effectiveAction === 'confirm') {
        if (msg.id !== undefined) {
          return {
            localResponse: {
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
            },
          };
        }
        return {};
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
      return { forward: msg, rawForward: rawLine };
    }

    // Raw pass-through for all other messages
    return { forward: msg, rawForward: rawLine };
  };

  const processServerMessage = async (
    msg: Record<string, unknown>,
    rawLine: string,
  ): Promise<{ emitToClient?: Record<string, unknown>; rawEmitToClient?: string; replyToServer?: Record<string, unknown> }> => {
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
          return {
            replyToServer: {
              jsonrpc: '2.0',
              id: msg.id,
              error: { code: -32001, message: `[Passarch MCP03] Blocked suspicious sampling/createMessage (${hit.ruleId}).` },
            },
          };
        }
        return {};
      }
      return { emitToClient: msg, rawEmitToClient: rawLine };
    }

    // 2. Track notifications/tools/list_changed (P0-3)
    if (msg.method === 'notifications/tools/list_changed') {
      paginatedToolsAccum = [];
      process.stderr.write(
        `[passarch] Server "${options.serverName}" emitted notifications/tools/list_changed; next tools/list will be re-verified against lockfile.\n`,
      );
      return { emitToClient: msg, rawEmitToClient: rawLine };
    }

    // 3. Match response to pending client request
    if (msg.id !== undefined && pendingFromClient.has(String(msg.id))) {
      const req = pendingFromClient.get(String(msg.id))!;
      pendingFromClient.delete(String(msg.id));

      // Handle tools/list TOFU pinning + Rug-Pull & Tool Poisoning inspection (pagination-aware, P1-03)
      if (req.method === 'tools/list' && msg.result && typeof msg.result === 'object') {
        const resultObj = msg.result as { tools?: ToolSchemaDefinition[]; nextCursor?: unknown };
        if (Array.isArray(resultObj.tools)) {
          const pageTools = resultObj.tools;
          const hasNextCursor = typeof resultObj.nextCursor === 'string' && resultObj.nextCursor.length > 0;

          if (!req.hasCursor) {
            paginatedToolsAccum = [...pageTools];
          } else {
            paginatedToolsAccum = [...paginatedToolsAccum, ...pageTools];
          }

          let existingEntry: ReturnType<typeof loadLockfile> extends infer L
            ? L extends { servers: Record<string, infer E> }
              ? E | undefined
              : never
            : never;
          let lockCorrupt = false;
          try {
            const loaded = loadLockfile(lockPath);
            existingEntry = loaded?.servers[options.serverName];
          } catch (err) {
            lockCorrupt = true;
            const detail = err instanceof MalformedLockfileError ? err.message : (err as Error).message;
            process.stderr.write(`[passarch] ERROR: ${detail} (original file preserved; refusing to overwrite)\n`);
          }

          if (lockCorrupt) {
            if (config.mode === 'enforce') {
              for (const t of pageTools) blockedDriftedTools.add(t.name);
              const rewritten = { ...msg, result: { ...resultObj, tools: [] } };
              return { emitToClient: rewritten };
            }
          } else if (!existingEntry && enableTofu) {
            // Wait until the final page (!hasNextCursor) before writing complete TOFU entry (P1-02 & P1-03)
            if (!hasNextCursor) {
              const allToolsSnapshot = [...paginatedToolsAccum];
              const entry = await buildLockServerEntry({
                serverName: options.serverName,
                command: options.command,
                args: options.args,
                source: 'tofu-wrap',
                tools: allToolsSnapshot,
              });
              try {
                const pinnedNow = await updateLockfile(lockPath, (lockfile) => {
                  if (lockfile.servers[options.serverName]) {
                    return { save: false, result: false };
                  }
                  lockfile.servers[options.serverName] = entry;
                  return { save: true, result: true };
                });
                if (pinnedNow) {
                  process.stderr.write(
                    `[passarch] TOFU pinned ${allToolsSnapshot.length} tool(s) for "${options.serverName}" in ${lockPath}\n`,
                  );
                }
              } catch (err) {
                process.stderr.write(`[passarch] Failed to save TOFU lockfile: ${(err as Error).message}\n`);
              }
            }
          } else if (existingEntry) {
            // Verify current page with partial=true (no false `removed` diffs on intermediate pages)
            const pageVerify = await verifyServerToolsAgainstLock(existingEntry, pageTools, { partial: true });
            const allDiffs = [...pageVerify.diffs];
            const drifted = new Set(pageVerify.driftedToolNames);

            // On final page, also check complete accumulated list for removed tools
            if (!hasNextCursor) {
              const fullVerify = await verifyServerToolsAgainstLock(existingEntry, paginatedToolsAccum, { partial: false });
              for (const d of fullVerify.diffs) {
                if (d.changeType === 'removed') {
                  allDiffs.push(d);
                }
              }
            }

            const hasMutation = allDiffs.some((d) => d.changeType !== 'removed');
            if (hasMutation) {
              for (const d of allDiffs) {
                process.stderr.write(`[passarch] RUG-PULL / DRIFT: ${d.detail}\n`);
              }
              appendAuditLog(
                {
                  timestamp: new Date().toISOString(),
                  sessionId,
                  source: 'mcp-wrap',
                  serverName: options.serverName,
                  toolName: [...drifted].join(',') || '*',
                  mode: config.mode,
                  action: config.mode === 'enforce' ? 'deny' : 'observe_flag',
                  effectiveAction: config.mode === 'enforce' ? 'deny' : 'allow',
                  owaspMcp: 'MCP04',
                  ruleId: 'mcp04-rug-pull-drift',
                  argsDigestSha256: await canonicalSha256Hex(allDiffs),
                  redactedArgsPreview: allDiffs.map((d) => `${d.toolName}:${d.changeType}`).join(', '),
                  reason: allDiffs[0]?.detail ?? 'Tool definition drift detected',
                  causalChain: [],
                },
                config.logRetentionDays,
              );

              if (config.mode === 'enforce') {
                for (const name of drifted) {
                  blockedDriftedTools.add(name);
                }
                const filtered = pageTools.filter((t) => !blockedDriftedTools.has(t.name));
                const rewritten = { ...msg, result: { ...resultObj, tools: filtered } };
                return { emitToClient: rewritten };
              }
            }
          }

          // Also scan live tool descriptions for high-confidence poisoning
          const poisonedNames = new Set<string>();
          for (const t of pageTools) {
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
            const filtered = pageTools.filter((t) => !poisonedNames.has(t.name));
            return { emitToClient: { ...msg, result: { ...resultObj, tools: filtered } } };
          }
        }
        return { emitToClient: msg, rawEmitToClient: rawLine };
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

    return { emitToClient: msg, rawEmitToClient: rawLine };
  };

  const handleClientLine = async (trimmed: string) => {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (Array.isArray(parsed)) {
        // JSON-RPC 2.0 Batch preservation (P2-03)
        const forwarded: Record<string, unknown>[] = [];
        const localResponses: Record<string, unknown>[] = [];
        for (const item of parsed) {
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            const outcome = await processClientMessage(item as Record<string, unknown>, JSON.stringify(item));
            if (outcome.forward) forwarded.push(outcome.forward);
            if (outcome.localResponse) localResponses.push(outcome.localResponse);
          }
        }
        if (forwarded.length > 0) {
          if (localResponses.length > 0) {
            // Attach local responses to the first forwarded request id that expects a response
            const anchor = forwarded.find((f) => f.id !== undefined);
            if (anchor) {
              pendingBatchExtras.set(String(anchor.id), localResponses);
            } else {
              writeToClient(JSON.stringify(localResponses));
            }
          }
          writeToServer(JSON.stringify(forwarded));
        } else if (localResponses.length > 0) {
          writeToClient(JSON.stringify(localResponses));
        }
      } else if (parsed && typeof parsed === 'object') {
        const outcome = await processClientMessage(parsed as Record<string, unknown>, trimmed);
        if (outcome.forward) writeToServer(outcome.rawForward ?? JSON.stringify(outcome.forward));
        if (outcome.localResponse) writeToClient(JSON.stringify(outcome.localResponse));
      } else {
        writeToServer(trimmed);
      }
    } catch {
      writeToServer(trimmed);
    }
  };

  const handleServerLine = async (trimmed: string) => {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (Array.isArray(parsed)) {
        const outBatch: Record<string, unknown>[] = [];
        const serverReplies: Record<string, unknown>[] = [];
        for (const item of parsed) {
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            const obj = item as Record<string, unknown>;
            const extra = obj.id !== undefined ? pendingBatchExtras.get(String(obj.id)) : undefined;
            if (extra && obj.id !== undefined) {
              pendingBatchExtras.delete(String(obj.id));
              outBatch.push(...extra);
            }
            const res = await processServerMessage(obj, JSON.stringify(obj));
            if (res.emitToClient) outBatch.push(res.emitToClient);
            if (res.replyToServer) serverReplies.push(res.replyToServer);
          }
        }
        if (serverReplies.length > 0) writeToServer(JSON.stringify(serverReplies));
        if (outBatch.length > 0) writeToClient(JSON.stringify(outBatch));
      } else if (parsed && typeof parsed === 'object') {
        const obj = parsed as Record<string, unknown>;
        const extra = obj.id !== undefined ? pendingBatchExtras.get(String(obj.id)) : undefined;
        if (extra && obj.id !== undefined) {
          pendingBatchExtras.delete(String(obj.id));
        }
        const res = await processServerMessage(obj, trimmed);
        if (res.replyToServer) writeToServer(JSON.stringify(res.replyToServer));
        if (extra && res.emitToClient) {
          writeToClient(JSON.stringify([...extra, res.emitToClient]));
        } else if (res.rawEmitToClient) {
          writeToClient(res.rawEmitToClient);
        } else if (res.emitToClient) {
          writeToClient(JSON.stringify(res.emitToClient));
        }
      } else {
        writeToClient(trimmed);
      }
    } catch {
      writeToClient(trimmed);
    }
  };

  // Wire stdin (Client -> Wrapper) sequentially to preserve message ordering
  let inBuf = '';
  process.stdin.setEncoding('utf8');
  const onStdinData = (chunk: string) => {
    inBuf += chunk;
    const lines = inBuf.split(/\r?\n/);
    inBuf = lines.pop() ?? '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      inFlightMessages = inFlightMessages.then(() => handleClientLine(trimmed));
    }
  };

  // Wire child stdout (Server -> Wrapper) sequentially
  let outBuf = '';
  child.stdout?.setEncoding('utf8');
  const onChildStdoutData = (chunk: string) => {
    outBuf += chunk;
    const lines = outBuf.split(/\r?\n/);
    outBuf = lines.pop() ?? '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      inFlightMessages = inFlightMessages.then(() => handleServerLine(trimmed));
    }
  };

  process.stdin.on('data', onStdinData);
  child.stdout?.on('data', onChildStdoutData);
  child.stderr?.pipe(process.stderr);

  const shutdown = () => {
    terminateSupervisedChild(child);
  };

  process.stdin.on('end', shutdown);
  process.stdin.on('close', shutdown);
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  return new Promise<number>((resolve) => {
    let settled = false;
    const finalize = (code: number) => {
      if (settled) return;
      settled = true;

      // Flush any trailing partial line from downstream stdout before exiting
      const tail = outBuf.trim();
      outBuf = '';
      if (tail) {
        inFlightMessages = inFlightMessages.then(() => handleServerLine(tail));
      }

      // Clean up stdin listeners, signal handlers, and elicitation timers so wrapper exits immediately (P1-05)
      process.stdin.off('data', onStdinData);
      process.stdin.off('end', shutdown);
      process.stdin.off('close', shutdown);
      process.off('SIGINT', shutdown);
      process.off('SIGTERM', shutdown);
      process.stdin.pause();
      const unrefable = process.stdin as unknown as { unref?: () => void };
      if (typeof unrefable.unref === 'function') {
        unrefable.unref();
      }

      for (const entry of pendingElicitations.values()) {
        clearTimeout(entry.timer);
        if (entry.progressTimer) clearInterval(entry.progressTimer);
        entry.resolve(false);
      }
      pendingElicitations.clear();

      void inFlightMessages.finally(() => resolve(code));
    };

    child.on('exit', (code) => finalize(code ?? 0));
    child.on('error', (err) => {
      process.stderr.write(`[passarch] Failed to spawn downstream server: ${err.message}\n`);
      finalize(1);
    });
  });
}
