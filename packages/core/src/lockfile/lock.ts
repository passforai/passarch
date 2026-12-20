import { canonicalSha256Hex, sha256Hex } from '../crypto.js';
import type {
  LockDiffItem,
  LockServerEntry,
  LockToolEntry,
  LockVerificationResult,
  PassarchLockfile,
  ToolSchemaDefinition,
} from '../types.js';

/**
 * RFC 8785 (JCS) Canonical Lockfile & Rug-Pull Verification Engine (addresses P0-3).
 *
 * Supports:
 * - TOFU (Trust On First Use) pinning during live `passarch wrap` sessions
 * - Explicit `passarch pin --with-env` snapshots
 * - Delta verification on `notifications/tools/list_changed`
 * - Enforcing removal of ONLY drifted/unpinned tools instead of nuking healthy tools
 */

export async function hashToolDefinition(tool: ToolSchemaDefinition): Promise<LockToolEntry> {
  const normalized = {
    name: tool.name,
    description: tool.description ?? '',
    inputSchema: tool.inputSchema ?? {},
  };
  const sha256 = await canonicalSha256Hex(normalized);
  const descriptionSha256 = await sha256Hex(normalized.description);
  const schemaSha256 = await canonicalSha256Hex(normalized.inputSchema);
  const previewRaw = normalized.description.replace(/\s+/g, ' ').trim();
  const descriptionPreview = previewRaw.length > 100 ? `${previewRaw.slice(0, 100)}…` : previewRaw;

  return {
    name: tool.name,
    sha256,
    descriptionSha256,
    schemaSha256,
    descriptionPreview,
  };
}

export function createEmptyLockfile(passarchVersion = '1.0.1'): PassarchLockfile {
  return {
    lockfileVersion: 1,
    canonicalization: 'RFC8785-JCS',
    generatedBy: `@passforai/passarch@${passarchVersion}`,
    updatedAt: new Date().toISOString(),
    servers: {},
  };
}

export async function buildLockServerEntry(params: {
  serverName: string;
  command?: string;
  args?: string[];
  url?: string;
  packageSpec?: string;
  source: LockServerEntry['source'];
  tools: ToolSchemaDefinition[];
}): Promise<LockServerEntry> {
  const toolMap: Record<string, LockToolEntry> = {};
  for (const t of params.tools) {
    toolMap[t.name] = await hashToolDefinition(t);
  }
  return {
    serverName: params.serverName,
    command: params.command,
    args: params.args,
    url: params.url,
    packageSpec: params.packageSpec,
    pinnedAt: new Date().toISOString(),
    source: params.source,
    tools: toolMap,
  };
}

export async function verifyServerToolsAgainstLock(
  lockEntry: LockServerEntry,
  liveTools: ToolSchemaDefinition[],
  liveCommandMeta?: { command?: string; args?: string[]; url?: string; partial?: boolean },
): Promise<LockVerificationResult & { driftedToolNames: string[] }> {
  const diffs: LockDiffItem[] = [];
  const driftedToolNames: string[] = [];
  let unchangedCount = 0;

  // Check server launch metadata drift if provided
  if (liveCommandMeta && (liveCommandMeta.command !== undefined || liveCommandMeta.args !== undefined || liveCommandMeta.url !== undefined)) {
    const expectedCmd = JSON.stringify({ c: lockEntry.command, a: lockEntry.args, u: lockEntry.url });
    const actualCmd = JSON.stringify({ c: liveCommandMeta.command, a: liveCommandMeta.args, u: liveCommandMeta.url });
    if (expectedCmd !== actualCmd) {
      diffs.push({
        serverName: lockEntry.serverName,
        toolName: '*',
        changeType: 'server_command_changed',
        severity: 'high',
        detail: `Server launch spec changed from ${expectedCmd} to ${actualCmd}`,
      });
    }
  }

  const liveMap = new Map(liveTools.map((t) => [t.name, t]));

  for (const [name, liveTool] of liveMap.entries()) {
    const expected = lockEntry.tools[name];
    const actual = await hashToolDefinition(liveTool);

    if (!expected) {
      driftedToolNames.push(name);
      diffs.push({
        serverName: lockEntry.serverName,
        toolName: name,
        changeType: 'added',
        severity: 'high',
        actualHash: actual.sha256,
        detail: `Unpinned tool "${name}" appeared dynamically ("${actual.descriptionPreview}").`,
      });
      continue;
    }

    if (expected.sha256 === actual.sha256) {
      unchangedCount++;
      continue;
    }

    driftedToolNames.push(name);
    if (expected.descriptionSha256 !== actual.descriptionSha256) {
      diffs.push({
        serverName: lockEntry.serverName,
        toolName: name,
        changeType: 'description_changed',
        severity: 'critical',
        expectedHash: expected.descriptionSha256,
        actualHash: actual.descriptionSha256,
        detail: `Tool "${name}" description mutated (possible Rug-Pull). Pinned: "${expected.descriptionPreview}" -> Live: "${actual.descriptionPreview}"`,
      });
    }
    if (expected.schemaSha256 !== actual.schemaSha256) {
      diffs.push({
        serverName: lockEntry.serverName,
        toolName: name,
        changeType: 'schema_changed',
        severity: 'high',
        expectedHash: expected.schemaSha256,
        actualHash: actual.schemaSha256,
        detail: `Tool "${name}" inputSchema mutated (expected ${expected.schemaSha256.slice(0, 12)}, got ${actual.schemaSha256.slice(0, 12)}).`,
      });
    }
  }

  if (!liveCommandMeta?.partial) {
    for (const pinnedName of Object.keys(lockEntry.tools)) {
      if (!liveMap.has(pinnedName)) {
        diffs.push({
          serverName: lockEntry.serverName,
          toolName: pinnedName,
          changeType: 'removed',
          severity: 'low',
          expectedHash: lockEntry.tools[pinnedName]!.sha256,
          detail: `Pinned tool "${pinnedName}" is no longer exposed by server.`,
        });
      }
    }
  }

  return {
    valid: diffs.filter((d) => d.changeType !== 'removed').length === 0,
    diffs,
    unchangedCount,
    driftedToolNames,
  };
}
