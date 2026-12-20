import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  canonicalSha256Hex,
  evaluateToolCall,
  recordToolResult,
  redactForLog,
  type GuardMode,
  type PassarchConfig,
} from '@passforai/passarch-core';
import { appendAuditLog, loadPassarchConfig, withSessionState } from '../config-store.js';

/**
 * First-class Client Hooks Adapter (Claude Code + Cursor) sharing the local
 * session taint state store (addresses P0-1: covers BOTH built-in tools like
 * Read/WebFetch/Bash AND all MCP tools with official session_id).
 */

export interface HookExecutionResult {
  exitCode: number;
  stdoutJson?: Record<string, unknown>;
  stderrMessage?: string;
}

function parseMcpToolIdentity(rawToolName: string, defaultServer: string): {
  serverName: string;
  toolName: string;
  isBuiltin: boolean;
} {
  // Claude Code MCP tool convention: mcp__<server>__<tool>
  const mcpMatch = /^mcp__([^_]+(?:_[^_]+)*)__(.+)$/.exec(rawToolName);
  if (mcpMatch) {
    return {
      serverName: mcpMatch[1]!,
      toolName: mcpMatch[2]!,
      isBuiltin: false,
    };
  }
  return { serverName: defaultServer, toolName: rawToolName, isBuiltin: true };
}

function extractNormalizedFilePath(
  input: Record<string, unknown>,
  fallback?: Record<string, unknown>,
): string | undefined {
  for (const src of [input, fallback]) {
    if (!src) continue;
    for (const key of ['file_path', 'path', 'filePath']) {
      const val = src[key];
      if (typeof val === 'string' && val.trim().length > 0) {
        return val;
      }
    }
  }
  return undefined;
}

function extractTextFromResponse(resp: unknown): string {
  if (typeof resp === 'string') return resp;
  if (!resp || typeof resp !== 'object') return '';
  try {
    return JSON.stringify(resp);
  } catch {
    return String(resp);
  }
}

export async function handleClaudeCodeHookPayload(
  payload: Record<string, unknown>,
  options?: { mode?: GuardMode; cwd?: string },
): Promise<HookExecutionResult> {
  const cwd = typeof payload.cwd === 'string' ? payload.cwd : options?.cwd ?? process.cwd();
  const baseConfig: PassarchConfig = loadPassarchConfig(cwd);
  const config: PassarchConfig = options?.mode ? { ...baseConfig, mode: options.mode } : baseConfig;

  const sessionId =
    typeof payload.session_id === 'string' && payload.session_id.trim()
      ? payload.session_id.trim()
      : 'claude-code-default';
  const eventName = String(payload.hook_event_name ?? 'PreToolUse');
  const rawToolName = String(payload.tool_name ?? '');
  const toolInput =
    payload.tool_input && typeof payload.tool_input === 'object'
      ? (payload.tool_input as Record<string, unknown>)
      : {};

  if (!rawToolName) return { exitCode: 0 };

  const { serverName, toolName, isBuiltin } = parseMcpToolIdentity(rawToolName, 'claude-code');

  if (eventName === 'PostToolUse') {
    const contentText = extractTextFromResponse(payload.tool_response ?? payload.tool_output ?? '');
    const filePath = extractNormalizedFilePath(toolInput, payload);

    await withSessionState(sessionId, async (state) => {
      await recordToolResult(
        state,
        {
          sessionId,
          serverName,
          toolName,
          contentText,
          filePath,
          isBuiltinClientTool: isBuiltin,
        },
        config,
      );
    });
    return { exitCode: 0 };
  }

  // PreToolUse evaluation
  const decision = await withSessionState(sessionId, async (state) =>
    evaluateToolCall(
      state,
      {
        sessionId,
        serverName,
        toolName,
        arguments: toolInput,
        isBuiltinClientTool: isBuiltin,
      },
      config,
    ),
  );

  if (decision.action !== 'allow') {
    const argsDigestSha256 = await canonicalSha256Hex(toolInput);
    appendAuditLog(
      {
        timestamp: new Date().toISOString(),
        sessionId,
        source: 'claude-code-hook',
        serverName,
        toolName,
        mode: config.mode,
        action: decision.action,
        effectiveAction: decision.effectiveAction,
        owaspMcp: decision.owaspMcp,
        ruleId: decision.ruleId,
        destination: decision.destination,
        argsDigestSha256,
        redactedArgsPreview: redactForLog(toolInput),
        reason: decision.reasonEn,
        causalChain: decision.causalChain,
      },
      config.logRetentionDays,
    );
  }

  if (decision.effectiveAction === 'deny') {
    return {
      exitCode: 0,
      stdoutJson: {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: decision.agentGuidanceEn ?? decision.reasonEn,
        },
      },
    };
  }

  if (decision.effectiveAction === 'confirm') {
    return {
      exitCode: 0,
      stdoutJson: {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'ask',
          permissionDecisionReason: decision.agentGuidanceEn ?? decision.reasonEn,
        },
      },
    };
  }

  return { exitCode: 0 };
}

export async function handleCursorHookPayload(
  payload: Record<string, unknown>,
  options?: { mode?: GuardMode; cwd?: string },
): Promise<HookExecutionResult> {
  const roots = Array.isArray(payload.workspace_roots) ? (payload.workspace_roots as string[]) : [];
  const cwd = roots[0] ?? options?.cwd ?? process.cwd();
  const baseConfig: PassarchConfig = loadPassarchConfig(cwd);
  const config: PassarchConfig = options?.mode ? { ...baseConfig, mode: options.mode } : baseConfig;

  const sessionId =
    typeof payload.conversation_id === 'string' && payload.conversation_id.trim()
      ? payload.conversation_id.trim()
      : 'cursor-default';
  const hookName = String(payload.hook_event_name ?? '');

  // Normalize Cursor hook event to Passarch tool call
  let serverName = 'cursor';
  let toolName = 'unknown';
  let toolInput: Record<string, unknown> = {};

  if (hookName === 'beforeShellExecution' || typeof payload.command === 'string') {
    toolName = 'Bash';
    toolInput = { command: String(payload.command ?? '') };
  } else if (hookName === 'beforeReadFile' || typeof payload.file_path === 'string' || typeof payload.path === 'string') {
    const fp = extractNormalizedFilePath(payload);
    toolName = 'read_file';
    toolInput = { file_path: fp ?? '' };
  } else {
    serverName = typeof payload.server_name === 'string' ? payload.server_name : 'cursor-mcp';
    toolName = typeof payload.tool_name === 'string' ? payload.tool_name : 'mcp_call';
    toolInput =
      payload.tool_input && typeof payload.tool_input === 'object'
        ? (payload.tool_input as Record<string, unknown>)
        : {};
  }

  if (hookName === 'afterMCPExecution' || hookName === 'afterFileEdit') {
    const contentText = extractTextFromResponse(payload.result_json ?? payload.tool_output ?? '');
    const filePath = extractNormalizedFilePath(toolInput, payload);
    await withSessionState(sessionId, async (state) => {
      await recordToolResult(
        state,
        {
          sessionId,
          serverName,
          toolName,
          contentText,
          filePath,
          isBuiltinClientTool: serverName === 'cursor',
        },
        config,
      );
    });
    return { exitCode: 0, stdoutJson: {} };
  }

  const decision = await withSessionState(sessionId, async (state) =>
    evaluateToolCall(
      state,
      {
        sessionId,
        serverName,
        toolName,
        arguments: toolInput,
        isBuiltinClientTool: serverName === 'cursor',
      },
      config,
    ),
  );

  if (decision.action !== 'allow') {
    const argsDigestSha256 = await canonicalSha256Hex(toolInput);
    appendAuditLog(
      {
        timestamp: new Date().toISOString(),
        sessionId,
        source: 'cursor-hook',
        serverName,
        toolName,
        mode: config.mode,
        action: decision.action,
        effectiveAction: decision.effectiveAction,
        owaspMcp: decision.owaspMcp,
        ruleId: decision.ruleId,
        destination: decision.destination,
        argsDigestSha256,
        redactedArgsPreview: redactForLog(toolInput),
        reason: decision.reasonEn,
        causalChain: decision.causalChain,
      },
      config.logRetentionDays,
    );
  }

  if (decision.effectiveAction === 'deny') {
    return {
      exitCode: 0,
      stdoutJson: {
        permission: 'deny',
        user_message: decision.reasonEn,
        agent_message: decision.agentGuidanceEn ?? decision.reasonEn,
      },
    };
  }
  if (decision.effectiveAction === 'confirm') {
    return {
      exitCode: 0,
      stdoutJson: {
        permission: 'ask',
        user_message: decision.reasonEn,
        agent_message: decision.agentGuidanceEn ?? decision.reasonEn,
      },
    };
  }

  return {
    exitCode: 0,
    stdoutJson: { permission: 'allow' },
  };
}

export function installHooksConfig(options: {
  client: 'claude-code' | 'cursor';
  mode: GuardMode;
  scope: 'project' | 'user';
  cwd?: string;
  configPath?: string;
  dryRun?: boolean;
  passarchCommand?: string;
}): { configPath: string; snippet: Record<string, unknown>; dryRun: boolean } {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  // Never emit unpinned `npx @passforai/passarch` (respects MCP04, P1-8)
  const cmdBase = options.passarchCommand ?? 'passarch';
  const dryRun = Boolean(options.dryRun);

  if (options.client === 'claude-code') {
    const targetPath = options.configPath
      ? path.resolve(cwd, options.configPath)
      : options.scope === 'user'
        ? path.join(os.homedir(), '.claude', 'settings.json')
        : path.join(cwd, '.claude', 'settings.json');
    const existing = fs.existsSync(targetPath)
      ? (JSON.parse(fs.readFileSync(targetPath, 'utf8')) as Record<string, unknown>)
      : {};
    const hooks =
      existing.hooks && typeof existing.hooks === 'object' ? { ...(existing.hooks as Record<string, unknown>) } : {};

    const preEntry = {
      matcher: '.*',
      hooks: [{ type: 'command', command: `${cmdBase} hook claude-code --mode ${options.mode}`, timeout: 10 }],
    };
    const postEntry = {
      matcher: '.*',
      hooks: [{ type: 'command', command: `${cmdBase} hook claude-code --mode ${options.mode}`, timeout: 10 }],
    };

    const mergeHookList = (prev: unknown, entry: Record<string, unknown>) => {
      const arr = Array.isArray(prev) ? prev.filter((item) => !JSON.stringify(item).includes('passarch hook')) : [];
      return [...arr, entry];
    };

    hooks.PreToolUse = mergeHookList(hooks.PreToolUse, preEntry);
    hooks.PostToolUse = mergeHookList(hooks.PostToolUse, postEntry);
    const updated = { ...existing, hooks };

    if (!dryRun) {
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, JSON.stringify(updated, null, 2) + '\n', 'utf8');
    }
    return { configPath: targetPath, snippet: updated, dryRun };
  }

  // Cursor hooks.json v1
  const targetPath = options.configPath
    ? path.resolve(cwd, options.configPath)
    : options.scope === 'user'
      ? path.join(os.homedir(), '.cursor', 'hooks.json')
      : path.join(cwd, '.cursor', 'hooks.json');
  const existing = fs.existsSync(targetPath)
    ? (JSON.parse(fs.readFileSync(targetPath, 'utf8')) as Record<string, unknown>)
    : { version: 1, hooks: {} };
  const hooks =
    existing.hooks && typeof existing.hooks === 'object' ? { ...(existing.hooks as Record<string, unknown>) } : {};

  const hookDef = { command: `${cmdBase} hook cursor --mode ${options.mode}`, timeout: 15 };
  const mergeCursor = (prev: unknown) => {
    const arr = Array.isArray(prev) ? prev.filter((item) => !JSON.stringify(item).includes('passarch hook')) : [];
    return [...arr, hookDef];
  };

  hooks.beforeShellExecution = mergeCursor(hooks.beforeShellExecution);
  hooks.beforeMCPExecution = mergeCursor(hooks.beforeMCPExecution);
  hooks.beforeReadFile = mergeCursor(hooks.beforeReadFile);
  hooks.afterMCPExecution = mergeCursor(hooks.afterMCPExecution);

  const updated = { version: 1, ...existing, hooks };
  if (!dryRun) {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, JSON.stringify(updated, null, 2) + '\n', 'utf8');
  }
  return { configPath: targetPath, snippet: updated, dryRun };
}
