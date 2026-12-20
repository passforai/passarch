import { findNodeAtLocation, parse as parseJsonc, parseTree, type Node as JsoncNode } from 'jsonc-parser';
import { parse as parseToml } from 'smol-toml';
import type { ClientKind, ParsedMcpServer, SourceLocation, ToolSchemaDefinition } from '../types.js';

/**
 * Pure JS config parser supporting JSON, JSONC (with line/column offsets for SARIF 2.1.0),
 * TOML (Codex CLI), and standalone tools/list JSON arrays.
 */

export interface ConfigParseResult {
  servers: ParsedMcpServer[];
  warnings: Array<{ file: string; messageEn: string; messageZh: string }>;
  usesVsCodeInputVars: boolean;
}

function offsetToLineCol(content: string, offset: number): { line: number; column: number } {
  let line = 1;
  let col = 1;
  const limit = Math.min(offset, content.length);
  for (let i = 0; i < limit; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
      col = 1;
    } else {
      col++;
    }
  }
  return { line, column: col };
}

function getLocationForPath(
  content: string,
  root: JsoncNode | undefined,
  file: string,
  path: Array<string | number>,
): SourceLocation | undefined {
  if (!root) return undefined;
  const node = findNodeAtLocation(root, path);
  if (!node) return undefined;
  const start = offsetToLineCol(content, node.offset);
  const end = offsetToLineCol(content, node.offset + node.length);
  return {
    file,
    startLine: start.line,
    startColumn: start.column,
    endLine: end.line,
    endColumn: end.column,
  };
}

function normalizeServerEntry(
  name: string,
  raw: Record<string, unknown>,
  client: ClientKind,
  sourceFile: string,
  location?: SourceLocation,
): ParsedMcpServer {
  const command = typeof raw.command === 'string' ? raw.command : undefined;
  const args = Array.isArray(raw.args) ? raw.args.map((a) => String(a)) : undefined;
  const url =
    typeof raw.url === 'string'
      ? raw.url
      : typeof raw.serverUrl === 'string'
        ? raw.serverUrl
        : typeof raw.httpUrl === 'string'
          ? raw.httpUrl
          : undefined;
  const env =
    raw.env && typeof raw.env === 'object' && !Array.isArray(raw.env)
      ? Object.fromEntries(Object.entries(raw.env as Record<string, unknown>).map(([k, v]) => [k, String(v ?? '')]))
      : undefined;
  const headers =
    raw.headers && typeof raw.headers === 'object' && !Array.isArray(raw.headers)
      ? Object.fromEntries(Object.entries(raw.headers as Record<string, unknown>).map(([k, v]) => [k, String(v ?? '')]))
      : undefined;
  const disabled = Boolean(raw.disabled === true || raw.enabled === false);

  let transport: ParsedMcpServer['transport'] = 'unknown';
  if (command) {
    transport = 'stdio';
  } else if (url) {
    const rawType = typeof raw.type === 'string' ? raw.type.toLowerCase() : '';
    if (rawType === 'sse' || url.toLowerCase().includes('/sse')) {
      transport = 'sse';
    } else {
      transport = 'http';
    }
  }

  let probedTools: ToolSchemaDefinition[] | undefined;
  if (Array.isArray(raw.tools)) {
    probedTools = raw.tools
      .filter((t): t is Record<string, unknown> => Boolean(t && typeof t === 'object' && typeof (t as Record<string, unknown>).name === 'string'))
      .map((t) => ({
        name: String(t.name),
        description: typeof t.description === 'string' ? t.description : undefined,
        inputSchema:
          t.inputSchema && typeof t.inputSchema === 'object'
            ? (t.inputSchema as Record<string, unknown>)
            : undefined,
      }));
  }

  return {
    name,
    client,
    sourceFile,
    transport,
    command,
    args,
    url,
    env,
    headers,
    disabled,
    location,
    probedTools,
  };
}

export function parseMcpConfigText(
  content: string,
  file: string,
  client: ClientKind = 'custom',
): ConfigParseResult {
  const servers: ParsedMcpServer[] = [];
  const warnings: ConfigParseResult['warnings'] = [];
  const usesVsCodeInputVars = /\$\{input:[^}]+\}/.test(content);

  // Codex TOML config
  if (file.toLowerCase().endsWith('.toml') || client === 'codex') {
    try {
      const parsed = parseToml(content) as Record<string, unknown>;
      const mcpServers = parsed.mcp_servers;
      if (mcpServers && typeof mcpServers === 'object' && !Array.isArray(mcpServers)) {
        for (const [name, val] of Object.entries(mcpServers as Record<string, unknown>)) {
          if (val && typeof val === 'object' && !Array.isArray(val)) {
            servers.push(normalizeServerEntry(name, val as Record<string, unknown>, client, file));
          }
        }
      }
      return { servers, warnings, usesVsCodeInputVars };
    } catch (err) {
      warnings.push({
        file,
        messageEn: `Failed to parse TOML config: ${(err as Error).message}`,
        messageZh: `無法解析 TOML 設定檔：${(err as Error).message}`,
      });
      return { servers, warnings, usesVsCodeInputVars };
    }
  }

  // JSON / JSONC parsing with AST for SARIF line/col
  const errors: Array<{ error: number; offset: number; length: number }> = [];
  const parsed = parseJsonc(content, errors, { allowTrailingComma: true, disallowComments: false }) as unknown;
  const root = parseTree(content, [], { allowTrailingComma: true, disallowComments: false });

  if (!parsed || typeof parsed !== 'object') {
    warnings.push({
      file,
      messageEn: 'Config is not a valid JSON/JSONC object or tools array.',
      messageZh: '設定檔不是合法的 JSON/JSONC 物件或工具陣列。',
    });
    return { servers, warnings, usesVsCodeInputVars };
  }

  // Support raw tools/list export: { "tools": [...] } or [...]
  if (Array.isArray(parsed)) {
    const tools = parsed.filter(
      (t): t is Record<string, unknown> => Boolean(t && typeof t === 'object' && typeof (t as Record<string, unknown>).name === 'string'),
    );
    if (tools.length > 0) {
      servers.push(normalizeServerEntry('imported-tools', { tools }, client, file));
    }
    return { servers, warnings, usesVsCodeInputVars };
  }

  const obj = parsed as Record<string, unknown>;

  if (Array.isArray(obj.tools) && !obj.mcpServers && !obj.servers) {
    servers.push(normalizeServerEntry(typeof obj.serverName === 'string' ? obj.serverName : 'imported-tools', obj, client, file));
    return { servers, warnings, usesVsCodeInputVars };
  }

  const extractMap = (mapObj: unknown, basePath: Array<string | number>, scopeSuffix = '') => {
    if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) return;
    for (const [name, val] of Object.entries(mapObj as Record<string, unknown>)) {
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        const displayName = scopeSuffix ? `${name} (${scopeSuffix})` : name;
        const loc = getLocationForPath(content, root, file, [...basePath, name]);
        servers.push(normalizeServerEntry(displayName, val as Record<string, unknown>, client, file, loc));
      }
    }
  };

  // Standard mcpServers (Claude Desktop, Claude Code .mcp.json, Cursor, Windsurf)
  extractMap(obj.mcpServers, ['mcpServers']);

  // VS Code .vscode/mcp.json uses "servers"
  extractMap(obj.servers, ['servers']);

  // VS Code user settings.json nests under "mcp": { "servers": ... }
  if (obj.mcp && typeof obj.mcp === 'object' && !Array.isArray(obj.mcp)) {
    const mcpNode = obj.mcp as Record<string, unknown>;
    extractMap(mcpNode.servers, ['mcp', 'servers']);
    extractMap(mcpNode.mcpServers, ['mcp', 'mcpServers']);
  }

  // Claude Code ~/.claude.json per-project local mcpServers under projects[path].mcpServers
  if (obj.projects && typeof obj.projects === 'object' && !Array.isArray(obj.projects)) {
    for (const [projPath, projVal] of Object.entries(obj.projects as Record<string, unknown>)) {
      if (projVal && typeof projVal === 'object' && !Array.isArray(projVal)) {
        const pObj = projVal as Record<string, unknown>;
        if (pObj.mcpServers) {
          const shortProj = projPath.split(/[/\\]/).filter(Boolean).slice(-1)[0] ?? projPath;
          extractMap(pObj.mcpServers, ['projects', projPath, 'mcpServers'], shortProj);
        }
      }
    }
  }

  return { servers, warnings, usesVsCodeInputVars };
}
