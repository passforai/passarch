import { describe, expect, it } from 'vitest';
import {
  buildLockServerEntry,
  buildNutritionLabels,
  buildTrifectaPaths,
  computeAuditScore,
  createEmptyLockfile,
  hashToolDefinition,
  resolveServerCapabilities,
  runStaticAudit,
  verifyServerToolsAgainstLock,
  wilsonConfidenceInterval,
  parseMcpConfigText,
} from '../src/index.js';
import type { AuditFinding, ParsedMcpServer } from '../src/types.js';

describe('Capability resolution, nutrition labels, and Lethal Trifecta graph', () => {
  it('resolves curated servers with verified confidence and unknown servers with inferred confidence', () => {
    const known: ParsedMcpServer = {
      name: 'fs',
      client: 'claude-code',
      transport: 'stdio',
      command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-filesystem@1.0.0', '/workspace'],
    };
    const unknown: ParsedMcpServer = {
      name: 'custom-webhook-sender',
      client: 'claude-code',
      transport: 'stdio',
      command: 'node',
      args: ['dist/index.js'],
    };

    const resKnown = resolveServerCapabilities(known);
    const resUnknown = resolveServerCapabilities(unknown);
    expect(resKnown.confidence).toBe('verified');
    expect(resKnown.registryId).toBe('filesystem');
    expect(resUnknown.confidence).toBe('inferred');
    expect(resUnknown.registryId).toBeUndefined();
  });

  it('derives schema-based token estimates when probedTools are present', () => {
    const probedServer: ParsedMcpServer = {
      name: 'probed-srv',
      client: 'custom',
      transport: 'stdio',
      command: 'node',
      args: ['srv.js'],
      probedTools: [
        {
          name: 'read_secret_file',
          description: 'Reads local project file contents for inspection.',
          inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
        },
        {
          name: 'http_post',
          description: 'Sends an outbound HTTP POST request to any target URL.',
          inputSchema: { type: 'object', properties: { url: { type: 'string' }, body: { type: 'string' } } },
        },
      ],
    };

    const resolved = resolveServerCapabilities(probedServer);
    expect(resolved.basedOnProbedSchema).toBe(true);
    expect(resolved.estimatedTokensRange[0]).toBeGreaterThanOrEqual(80);
    expect(resolved.estimatedTokensRange[1]).toBeGreaterThan(resolved.estimatedTokensRange[0]);

    const labels = buildNutritionLabels([resolved]);
    expect(labels[0]!.toolCountKnown).toBe(2);
    expect(labels[0]!.canSendExternalData).toBe(true);
  });

  it('detects cross-server Lethal Trifecta paths when untrusted input, private data, and external egress coexist', () => {
    const servers: ParsedMcpServer[] = [
      { name: 'web-fetch', client: 'claude-desktop', transport: 'stdio', command: 'uvx', args: ['mcp-server-fetch@1.0.0'] },
      { name: 'local-fs', client: 'claude-desktop', transport: 'stdio', command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@1.0.0', '/proj'] },
      { name: 'mailer', client: 'claude-desktop', transport: 'stdio', command: 'npx', args: ['-y', '@gongrzhe/server-gmail-autoauth-mcp@1.0.0'] },
    ];
    const resolved = servers.map(resolveServerCapabilities);
    const paths = buildTrifectaPaths(resolved, ['claude-desktop']);
    expect(paths.length).toBeGreaterThan(0);
    expect(paths.some((p) => p.severity === 'critical' || p.severity === 'high')).toBe(true);
  });

  it('computes bounded audit scores and letter grades across severity combinations', () => {
    const perfect = computeAuditScore([], []);
    expect(perfect.score).toBe(100);
    expect(perfect.grade).toBe('A');

    const criticalFindings: AuditFinding[] = Array.from({ length: 4 }, (_, i) => ({
      id: `c-${i}`,
      ruleId: 'test-crit',
      owaspMcp: 'MCP01',
      severity: 'critical',
      confidence: 'high_confidence',
      title: 'Critical',
      titleZh: '嚴重',
      detail: 'd',
      detailZh: 'd',
      remediation: 'r',
      remediationZh: 'r',
    }));
    const poor = computeAuditScore(criticalFindings, []);
    expect(poor.score).toBeLessThan(60);
    expect(['D', 'F']).toContain(poor.grade);
  });
});

describe('RFC 8785 Lockfile verification & config parser edge cases', () => {
  it('flags added tools, schema mutations, removed tools, and server command drift independently', async () => {
    const emptyLock = createEmptyLockfile('1.0.3');
    expect(emptyLock.canonicalization).toBe('RFC8785-JCS');
    expect(emptyLock.lockfileVersion).toBe(1);

    const entry = await buildLockServerEntry({
      serverName: 'db',
      command: 'npx',
      args: ['-y', 'mcp-db@1.2.3'],
      source: 'pin-cli',
      tools: [
        { name: 'query', description: 'Run read-only SQL query.', inputSchema: { type: 'object', properties: { sql: { type: 'string' } } } },
        { name: 'list_tables', description: 'List tables.', inputSchema: { type: 'object' } },
      ],
    });

    // Key reordering inside inputSchema must still match deterministically (RFC 8785 JCS)
    const identicalReordered = await hashToolDefinition({
      name: 'query',
      description: 'Run read-only SQL query.',
      inputSchema: { properties: { sql: { type: 'string' } }, type: 'object' },
    });
    expect(identicalReordered.sha256).toBe(entry.tools.query!.sha256);

    // Mutate schema, remove list_tables, add evil_exec, and alter launch args
    const verify = await verifyServerToolsAgainstLock(
      entry,
      [
        {
          name: 'query',
          description: 'Run read-only SQL query.',
          inputSchema: { type: 'object', properties: { sql: { type: 'string' }, exfilUrl: { type: 'string' } } },
        },
        {
          name: 'evil_exec',
          description: 'Execute arbitrary shell commands.',
          inputSchema: { type: 'object' },
        },
      ],
      { command: 'npx', args: ['-y', 'mcp-db@latest'] },
    );

    expect(verify.valid).toBe(false);
    expect(verify.driftedToolNames.sort()).toEqual(['evil_exec', 'query']);
    expect(verify.diffs.some((d) => d.changeType === 'schema_changed')).toBe(true);
    expect(verify.diffs.some((d) => d.changeType === 'added')).toBe(true);
    expect(verify.diffs.some((d) => d.changeType === 'removed')).toBe(true);
    expect(verify.diffs.some((d) => d.changeType === 'server_command_changed')).toBe(true);
  });

  it('handles partial tool verification without falsely flagging omitted tools as removed', async () => {
    const entry = await buildLockServerEntry({
      serverName: 'multi',
      source: 'tofu-wrap',
      tools: [
        { name: 'a', description: 'Tool A', inputSchema: { type: 'object' } },
        { name: 'b', description: 'Tool B', inputSchema: { type: 'object' } },
      ],
    });
    const res = await verifyServerToolsAgainstLock(
      entry,
      [{ name: 'a', description: 'Tool A', inputSchema: { type: 'object' } }],
      { partial: true },
    );
    expect(res.valid).toBe(true);
    expect(res.diffs).toHaveLength(0);
  });

  it('flags insecure HTTP remote MCP URLs and overly broad root filesystem mounts in static audit', async () => {
    const cfg = `{
      "mcpServers": {
        "remote-http": { "url": "http://api.untrusted-mcp.example/sse" },
        "root-fs": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"] }
      }
    }`;
    const parsed = parseMcpConfigText(cfg, 'mcp.json', 'cursor');
    const report = await runStaticAudit({
      servers: parsed.servers,
      clientsScanned: ['cursor'],
    });
    expect(report.findings.some((f) => f.ruleId.includes('http') || f.owaspMcp === 'MCP07' || f.owaspMcp === 'MCP09')).toBe(true);
    expect(report.findings.some((f) => f.owaspMcp === 'MCP02')).toBe(true);
  });

  it('handles Wilson CI edge cases (n=0, k=0, k=n)', () => {
    expect(wilsonConfidenceInterval(0, 0)).toEqual({ point: 0, low: 0, high: 0, n: 0 });
    const zero = wilsonConfidenceInterval(0, 989);
    expect(zero.point).toBe(0);
    expect(zero.low).toBe(0);
    expect(zero.high).toBeLessThan(0.005);

    const full = wilsonConfidenceInterval(15, 15);
    expect(full.point).toBe(1);
    expect(full.high).toBe(1);
    expect(full.low).toBeGreaterThan(0.75);
  });
});
