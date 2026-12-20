import {
  findNodeAtLocation,
  parse as parseJsonc,
  parseTree,
  printParseErrorCode,
  type Node as JsoncNode,
} from 'jsonc-parser';
import { parse as parseToml } from 'smol-toml';
import type {
  ClientKind,
  ConfigParseIssue,
  ConfigParseStatus,
  ParsedMcpServer,
  SourceLocation,
  ToolSchemaDefinition,
} from '../types.js';

/**
 * Pure JS config parser supporting JSON, JSONC (with line/column offsets for SARIF 2.1.0),
 * TOML (Codex CLI), and standalone tools/list JSON arrays.
 */

export interface ConfigParseResult {
  status: ConfigParseStatus;
  servers: ParsedMcpServer[];
  errors: ConfigParseIssue[];
  warnings: ConfigParseIssue[];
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
  const errors: ConfigParseIssue[] = [];
  const warnings: ConfigParseIssue[] = [];
  const usesVsCodeInputVars = /\$\{input:[^}]+\}/.test(content);

  if (!content.trim()) {
    const issue: ConfigParseIssue = {
      file,
      line: 1,
      column: 1,
      messageEn: 'Config file is empty; no MCP servers could be evaluated.',
      messageZh: '設定檔內容為空白，無法評分任何 MCP 伺服器。',
    };
    warnings.push(issue);
    return { status: 'empty', servers, errors, warnings, usesVsCodeInputVars };
  }

  // Codex TOML config
  if (file.toLowerCase().endsWith('.toml') || client === 'codex') {
    try {
      const parsed = parseToml(content) as Record<string, unknown>;
      const mcpServers = parsed.mcp_servers;
      if (mcpServers !== undefined) {
        if (!mcpServers || typeof mcpServers !== 'object' || Array.isArray(mcpServers)) {
          const issue: ConfigParseIssue = {
            file,
            messageEn: 'Invalid TOML structure: "mcp_servers" must be a table of server definitions.',
            messageZh: 'TOML 結構錯誤：「mcp_servers」必須為伺服器定義表（table）。',
          };
          errors.push(issue);
          warnings.push(issue);
          return { status: 'invalid', servers, errors, warnings, usesVsCodeInputVars };
        }
        for (const [name, val] of Object.entries(mcpServers as Record<string, unknown>)) {
          if (val && typeof val === 'object' && !Array.isArray(val)) {
            servers.push(normalizeServerEntry(name, val as Record<string, unknown>, client, file));
          } else {
            errors.push({
              file,
              messageEn: `Invalid server entry "${name}" in mcp_servers (expected table).`,
              messageZh: `mcp_servers 中的伺服器項目「${name}」格式錯誤（應為 table）。`,
            });
          }
        }
      }
      const status: ConfigParseStatus =
        errors.length > 0 ? (servers.length > 0 ? 'partial' : 'invalid') : servers.length > 0 ? 'ok' : 'empty';
      return { status, servers, errors, warnings, usesVsCodeInputVars };
    } catch (err) {
      const issue: ConfigParseIssue = {
        file,
        messageEn: `Failed to parse TOML config: ${(err as Error).message}`,
        messageZh: `無法解析 TOML 設定檔：${(err as Error).message}`,
      };
      errors.push(issue);
      warnings.push(issue);
      return { status: 'invalid', servers, errors, warnings, usesVsCodeInputVars };
    }
  }

  // JSON / JSONC parsing with AST for SARIF line/col
  const jsoncErrors: Array<{ error: number; offset: number; length: number }> = [];
  const parsed = parseJsonc(content, jsoncErrors, { allowTrailingComma: true, disallowComments: false }) as unknown;
  const root = parseTree(content, [], { allowTrailingComma: true, disallowComments: false });

  for (const e of jsoncErrors) {
    const pos = offsetToLineCol(content, e.offset);
    const codeName = printParseErrorCode(e.error);
    const issue: ConfigParseIssue = {
      file,
      line: pos.line,
      column: pos.column,
      messageEn: `JSON/JSONC syntax error (${codeName}) at line ${pos.line}, column ${pos.column}.`,
      messageZh: `JSON/JSONC 語法錯誤（${codeName}），位置第 ${pos.line} 行第 ${pos.column} 欄。`,
    };
    errors.push(issue);
    warnings.push(issue);
  }

  if (!parsed || typeof parsed !== 'object') {
    if (errors.length === 0) {
      const issue: ConfigParseIssue = {
        file,
        line: 1,
        column: 1,
        messageEn: 'Config is not a valid JSON/JSONC object or tools array.',
        messageZh: '設定檔不是合法的 JSON/JSONC 物件或工具陣列。',
      };
      errors.push(issue);
      warnings.push(issue);
    }
    return { status: 'invalid', servers, errors, warnings, usesVsCodeInputVars };
  }

  // Support raw tools/list export: { "tools": [...] } or [...]
  if (Array.isArray(parsed)) {
    const tools = parsed.filter(
      (t): t is Record<string, unknown> => Boolean(t && typeof t === 'object' && typeof (t as Record<string, unknown>).name === 'string'),
    );
    if (tools.length > 0) {
      servers.push(normalizeServerEntry('imported-tools', { tools }, client, file));
    }
    const status: ConfigParseStatus =
      errors.length > 0 ? (servers.length > 0 ? 'partial' : 'invalid') : servers.length > 0 ? 'ok' : 'empty';
    return { status, servers, errors, warnings, usesVsCodeInputVars };
  }

  const obj = parsed as Record<string, unknown>;

  if (Array.isArray(obj.tools) && !obj.mcpServers && !obj.servers) {
    servers.push(normalizeServerEntry(typeof obj.serverName === 'string' ? obj.serverName : 'imported-tools', obj, client, file));
    const status: ConfigParseStatus = errors.length > 0 ? 'partial' : 'ok';
    return { status, servers, errors, warnings, usesVsCodeInputVars };
  }

  const extractMap = (mapObj: unknown, basePath: Array<string | number>, scopeSuffix = '') => {
    if (mapObj === undefined) return;
    if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) {
      const fieldPath = basePath.join('.');
      const loc = getLocationForPath(content, root, file, basePath);
      const issue: ConfigParseIssue = {
        file,
        line: loc?.startLine,
        column: loc?.startColumn,
        messageEn: `Invalid "${fieldPath}" field: expected an object mapping server names to configurations.`,
        messageZh: `欄位「${fieldPath}」型別錯誤：預期為以伺服器名稱為鍵的物件。`,
      };
      errors.push(issue);
      warnings.push(issue);
      return;
    }
    for (const [name, val] of Object.entries(mapObj as Record<string, unknown>)) {
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        const displayName = scopeSuffix ? `${name} (${scopeSuffix})` : name;
        const loc = getLocationForPath(content, root, file, [...basePath, name]);
        servers.push(normalizeServerEntry(displayName, val as Record<string, unknown>, client, file, loc));
      } else {
        const loc = getLocationForPath(content, root, file, [...basePath, name]);
        errors.push({
          file,
          line: loc?.startLine,
          column: loc?.startColumn,
          messageEn: `Invalid server entry "${name}" under "${basePath.join('.')}" (expected object).`,
          messageZh: `「${basePath.join('.')}」下的伺服器項目「${name}」格式錯誤（應為物件）。`,
        });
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
        if (pObj.mcpServers !== undefined) {
          const shortProj = projPath.split(/[/\\]/).filter(Boolean).slice(-1)[0] ?? projPath;
          extractMap(pObj.mcpServers, ['projects', projPath, 'mcpServers'], shortProj);
        }
      }
    }
  }

  const status: ConfigParseStatus =
    errors.length > 0 ? (servers.length > 0 ? 'partial' : 'invalid') : servers.length > 0 ? 'ok' : 'empty';
  return { status, servers, errors, warnings, usesVsCodeInputVars };
}
