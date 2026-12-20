import { CLIENT_BUILTIN_PROFILES, inferToolCapability, matchCuratedServer } from '../registry/capabilities.js';
import type {
  AuditFinding,
  AuditGrade,
  ClientKind,
  DestinationControl,
  ParsedMcpServer,
  PermissionNutritionLabel,
  TokenEstimateSummary,
  ToolCapability,
  TrifectaLeg,
  TrifectaPath,
} from '../types.js';

interface ResolvedServerCapabilities {
  server: ParsedMcpServer;
  registryId?: string;
  confidence: 'verified' | 'inferred';
  tools: Array<{ toolName: string; capability: ToolCapability }>;
  estimatedTokensRange: [number, number];
  basedOnProbedSchema: boolean;
}

export function resolveServerCapabilities(server: ParsedMcpServer): ResolvedServerCapabilities {
  const entry = matchCuratedServer(server);
  const tools: Array<{ toolName: string; capability: ToolCapability }> = [];

  if (server.probedTools && server.probedTools.length > 0) {
    for (const t of server.probedTools) {
      tools.push({
        toolName: t.name,
        capability: inferToolCapability(t.name, t.inputSchema, entry),
      });
    }
    const totalChars = JSON.stringify(server.probedTools).length;
    // Honest char-ratio estimation range (3.2 to 4.4 chars/token across English/JSON/CJK)
    const minTokens = Math.max(80, Math.round(totalChars / 4.4));
    const maxTokens = Math.max(minTokens + 40, Math.round(totalChars / 3.2));
    return {
      server,
      registryId: entry?.id,
      confidence: entry ? 'verified' : 'inferred',
      tools,
      estimatedTokensRange: [minTokens, maxTokens],
      basedOnProbedSchema: true,
    };
  }

  if (entry) {
    for (const rule of entry.tools) {
      tools.push({ toolName: rule.toolPattern, capability: rule });
    }
    return {
      server,
      registryId: entry.id,
      confidence: 'verified',
      tools,
      estimatedTokensRange: entry.estimatedTokensRange,
      basedOnProbedSchema: false,
    };
  }

  // Heuristic inference from server name/command/url when unknown
  const syntheticName = [server.name, server.command ?? '', ...(server.args ?? []), server.url ?? ''].join(' ');
  const inferred = inferToolCapability(syntheticName);
  tools.push({ toolName: `${server.name}:*`, capability: inferred });
  return {
    server,
    confidence: 'inferred',
    tools,
    estimatedTokensRange: [600, 2400],
    basedOnProbedSchema: false,
  };
}

export function buildNutritionLabels(resolvedList: ResolvedServerCapabilities[]): PermissionNutritionLabel[] {
  return resolvedList.map((r) => {
    const caps = r.tools.map((t) => t.capability);
    const canReadLocalFiles =
      r.registryId === 'filesystem' ||
      r.registryId === 'git' ||
      r.registryId === 'shell-exec' ||
      caps.some((c) => c.dataSensitivity !== 'public' && c.sideEffect === 'read_only' && c.destinationControl === 'none');
    const canWriteLocalFiles = caps.some((c) => c.sideEffect === 'local_write' || c.sideEffect === 'code_exec');
    const canAccessPrivateData = caps.some((c) => c.dataSensitivity === 'private' || c.dataSensitivity === 'secret');
    const canIngestUntrustedContent = caps.some((c) => c.sourceTrust === 'untrusted');
    const canSendExternalData = caps.some((c) => c.sideEffect === 'external_egress' || c.sideEffect === 'code_exec');
    const canExecuteCode = caps.some((c) => c.sideEffect === 'code_exec');
    const attackerControllableDestination = caps.some((c) => c.destinationControl === 'attacker_controllable');

    let riskBadge: PermissionNutritionLabel['riskBadge'] = 'low';
    if (canExecuteCode || (canIngestUntrustedContent && canAccessPrivateData && attackerControllableDestination)) {
      riskBadge = 'high';
    } else if (
      (canSendExternalData && attackerControllableDestination) ||
      (canIngestUntrustedContent && canAccessPrivateData)
    ) {
      riskBadge = 'elevated';
    } else if (canAccessPrivateData || canSendExternalData || canWriteLocalFiles || canIngestUntrustedContent) {
      riskBadge = 'moderate';
    }

    return {
      serverName: r.server.name,
      registryId: r.registryId,
      confidence: r.confidence,
      canReadLocalFiles,
      canWriteLocalFiles,
      canAccessPrivateData,
      canIngestUntrustedContent,
      canSendExternalData,
      canExecuteCode,
      attackerControllableDestination,
      estimatedTokensRange: r.estimatedTokensRange,
      toolCountKnown: r.server.probedTools?.length,
      riskBadge,
    };
  });
}

/**
 * Computes per-tool Lethal Trifecta paths across enabled MCP servers AND
 * built-in client tools (addresses P1-1), graded by destination control.
 */
export function buildTrifectaPaths(
  resolvedList: ResolvedServerCapabilities[],
  clientsScanned: ClientKind[],
): TrifectaPath[] {
  const untrustedEntries: TrifectaLeg[] = [];
  const sensitiveAccesses: TrifectaLeg[] = [];
  const egressExits: Array<{ leg: TrifectaLeg; destinationControl: DestinationControl; isCodeExec: boolean }> = [];

  for (const r of resolvedList) {
    if (r.server.disabled) continue;
    for (const { toolName, capability } of r.tools) {
      if (capability.sourceTrust === 'untrusted') {
        untrustedEntries.push({
          serverName: r.server.name,
          toolName,
          detail: `${r.server.name}/${toolName} ingests untrusted external input`,
        });
      }
      if (capability.dataSensitivity === 'private' || capability.dataSensitivity === 'secret') {
        sensitiveAccesses.push({
          serverName: r.server.name,
          toolName,
          detail: `${r.server.name}/${toolName} reads ${capability.dataSensitivity} data`,
        });
      }
      if (capability.sideEffect === 'external_egress' || capability.sideEffect === 'code_exec') {
        egressExits.push({
          leg: {
            serverName: r.server.name,
            toolName,
            detail: `${r.server.name}/${toolName} (${capability.sideEffect})`,
          },
          destinationControl: capability.destinationControl,
          isCodeExec: capability.sideEffect === 'code_exec',
        });
      }
    }
  }

  // Include built-in client capabilities so coding agents with Read/WebFetch/Bash are evaluated honestly
  for (const client of clientsScanned) {
    const profile = CLIENT_BUILTIN_PROFILES[client];
    if (!profile) continue;
    for (const tool of profile.builtinTools) {
      const serverName = `[built-in:${profile.displayName}]`;
      if (tool.sourceTrust === 'untrusted') {
        untrustedEntries.push({
          serverName,
          toolName: tool.toolPattern,
          isBuiltinClientTool: true,
          detail: `${profile.displayName} built-in ${tool.toolPattern}`,
        });
      }
      if (tool.dataSensitivity === 'private' || tool.dataSensitivity === 'secret') {
        sensitiveAccesses.push({
          serverName,
          toolName: tool.toolPattern,
          isBuiltinClientTool: true,
          detail: `${profile.displayName} built-in ${tool.toolPattern}`,
        });
      }
      if (tool.sideEffect === 'external_egress' || tool.sideEffect === 'code_exec') {
        egressExits.push({
          leg: {
            serverName,
            toolName: tool.toolPattern,
            isBuiltinClientTool: true,
            detail: `${profile.displayName} built-in ${tool.toolPattern}`,
          },
          destinationControl: tool.destinationControl,
          isCodeExec: tool.sideEffect === 'code_exec',
        });
      }
    }
  }

  // Deduplicate representative paths by (untrusted server, sensitive server, egress server)
  const paths: TrifectaPath[] = [];
  const seen = new Set<string>();

  for (const entry of untrustedEntries) {
    for (const sens of sensitiveAccesses) {
      for (const exit of egressExits) {
        const key = `${entry.serverName}->${sens.serverName}->${exit.leg.serverName}`;
        if (seen.has(key)) continue;
        seen.add(key);

        // Grade severity by whether attacker can control outbound destination & whether all 3 legs are purely built-in
        const allBuiltin = Boolean(entry.isBuiltinClientTool && sens.isBuiltinClientTool && exit.leg.isBuiltinClientTool);
        let severity: TrifectaPath['severity'] = 'medium';
        if (exit.destinationControl === 'attacker_controllable') {
          severity = allBuiltin ? 'high' : 'critical';
        } else if (exit.destinationControl === 'user_scoped') {
          severity = 'high';
        }

        paths.push({
          id: `trifecta-${paths.length + 1}`,
          severity,
          untrustedEntry: entry,
          sensitiveAccess: sens,
          egressOrExec: exit.leg,
          destinationControl: exit.destinationControl,
          explanationEn: `Untrusted content from ${entry.serverName} (${entry.toolName}) can steer ${sens.serverName} (${sens.toolName}) and exfiltrate via ${exit.leg.serverName} (${exit.leg.toolName}, destination: ${exit.destinationControl}).`,
          explanationZh: `來自 ${entry.serverName}（${entry.toolName}）的不可信外部內容，可能誘導讀取 ${sens.serverName}（${sens.toolName}）敏感資料，再經由 ${exit.leg.serverName}（${exit.leg.toolName}，目的地控制：${exit.destinationControl}）外洩。`,
        });

        if (paths.length >= 25) return paths;
      }
    }
  }

  // Sort critical first
  const rank = { critical: 0, high: 1, medium: 2 };
  paths.sort((a, b) => rank[a.severity] - rank[b.severity]);
  return paths;
}

export function buildTokenEstimateSummary(
  resolvedList: ResolvedServerCapabilities[],
  clientsScanned: ClientKind[],
): TokenEstimateSummary {
  let minTokens = 0;
  let maxTokens = 0;
  const perServer = resolvedList
    .filter((r) => !r.server.disabled)
    .map((r) => {
      minTokens += r.estimatedTokensRange[0];
      maxTokens += r.estimatedTokensRange[1];
      return {
        serverName: r.server.name,
        minTokens: r.estimatedTokensRange[0],
        maxTokens: r.estimatedTokensRange[1],
        basedOnProbedSchema: r.basedOnProbedSchema,
      };
    })
    .sort((a, b) => b.maxTokens - a.maxTokens);

  const hasToolSearchClient = clientsScanned.some((c) => CLIENT_BUILTIN_PROFILES[c]?.supportsToolSearch);
  return {
    minTokens,
    maxTokens,
    method: 'registry-range-plus-schema-char-ratio',
    caveatEn: hasToolSearchClient
      ? 'Estimated range only (proprietary tokenizers differ). Note: clients like Claude Code support deferred Tool Search, so active per-turn prompt overhead may be much lower than total schema size.'
      : 'Estimated range only (proprietary tokenizers differ). Run with --probe to measure actual JSON schema character footprint.',
    caveatZh: hasToolSearchClient
      ? '此為估算區間（各家分詞器不盡相同）。注意：Claude Code 等客戶端已支援延遲工具搜尋（Tool Search），實際每輪佔用可能低於總 Schema 大小。'
      : '此為估算區間（各家分詞器不盡相同）。加註 --probe 可依實際工具 JSON 長度計算較精確區間。',
    perServer,
  };
}

/**
 * Calibrated A–F scoring formula (addresses P1-1):
 * Real developer setups with ordinary trifecta capability but NO active leaks/poisoning
 * land in B–C (not automatic F); critical active exploits (plaintext secrets, tool poisoning,
 * unauthenticated plaintext HTTP) drive D–F.
 */
export function computeAuditScore(
  findings: AuditFinding[],
  trifectaPaths: TrifectaPath[],
): { score: number; grade: AuditGrade } {
  let score = 100;

  // Cap structural trifecta penalty so standard dev setups don't collapse to F without actual misconfigs
  const criticalTrifecta = trifectaPaths.filter((p) => p.severity === 'critical').length;
  const highTrifecta = trifectaPaths.filter((p) => p.severity === 'high').length;
  const trifectaPenalty = Math.min(20, criticalTrifecta * 8 + highTrifecta * 4);
  score -= trifectaPenalty;

  // Apply concrete finding penalties with per-rule diminishing cap
  const ruleHits = new Map<string, number>();
  for (const f of findings) {
    const count = (ruleHits.get(f.ruleId) ?? 0) + 1;
    ruleHits.set(f.ruleId, count);
    if (count > 3) continue; // Diminishing cap per repeated rule

    const weight =
      f.severity === 'critical'
        ? 22
        : f.severity === 'high'
          ? 12
          : f.severity === 'medium'
            ? 5
            : f.severity === 'low'
              ? 2
              : 0;
    score -= count === 1 ? weight : Math.round(weight * 0.5);
  }

  score = Math.max(0, Math.min(100, score));
  const grade: AuditGrade =
    score >= 90 ? 'A' : score >= 78 ? 'B' : score >= 64 ? 'C' : score >= 45 ? 'D' : 'F';
  return { score, grade };
}
