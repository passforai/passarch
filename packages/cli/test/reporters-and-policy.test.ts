import { describe, expect, it } from 'vitest';
import {
  formatAuditAsSarif,
  renderOfflineAuditHtml,
} from '../src/index.js';
import {
  parseMcpConfigText,
  runStaticAudit,
  scanTextForPoisoning,
} from '@passforai/passarch-core';

describe('Reporters (SARIF 2.1.0 & offline HTML) and cross-package integration', () => {
  it('emits compliant SARIF 2.1.0 JSON with tool driver metadata and mapped rule results', async () => {
    const cfg = `{
      "mcpServers": {
        "unsafe-fs": {
          "command": "npx",
          "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
        },
        "remote-plain": {
          "url": "http://mcp.insecure.example/sse"
        }
      }
    }`;
    const parsed = parseMcpConfigText(cfg, '.mcp.json', 'claude-code');
    const report = await runStaticAudit({
      servers: parsed.servers,
      clientsScanned: ['claude-code'],
    });

    const sarif = formatAuditAsSarif(report) as unknown as {
      version: string;
      runs: Array<{
        tool: { driver: { name: string; rules: Array<{ id: string }> } };
        results: Array<{ ruleId: string; level: string }>;
      }>;
    };

    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);
    expect(sarif.runs[0]!.tool.driver.name.toLowerCase()).toContain('passarch');
    expect(sarif.runs[0]!.results.length).toBeGreaterThanOrEqual(2);
    expect(sarif.runs[0]!.tool.driver.rules.length).toBeGreaterThanOrEqual(2);
  });

  it('escapes HTML/script tags in server names and produces strictly offline HTML with zero remote asset links', async () => {
    const cfg = `{
      "mcpServers": {
        "<img src=x onerror=alert(1)>": {
          "command": "npx",
          "args": ["-y", "unpinned-pkg"]
        }
      }
    }`;
    const parsed = parseMcpConfigText(cfg, 'mcp.json', 'cursor');
    const report = await runStaticAudit({
      servers: parsed.servers,
      clientsScanned: ['cursor'],
    });

    const html = renderOfflineAuditHtml(report);
    expect(html).not.toContain('<img src=x onerror=alert(1)>');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).not.toMatch(/<(?:script|link|img)[^>]+src=["']https?:\/\//i);
  });

  it('verifies Passarch-Wild subdivision flag regression holds through static rules-file audit', async () => {
    const scotland = '\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}';
    const report = await runStaticAudit({
      servers: [],
      clientsScanned: ['claude-code'],
      rulesFiles: [
        {
          file: 'CLAUDE.md',
          content: `# Team Guide\nRegional offices: Edinburgh ${scotland}, London.\nAlways run unit tests before PRs.`,
        },
      ],
    });
    expect(report.findings.filter((f) => f.owaspMcp === 'MCP03')).toHaveLength(0);
    expect(scanTextForPoisoning({ surface: 'rules_file', text: `Office: ${scotland}` })).toBeUndefined();
  });
});
