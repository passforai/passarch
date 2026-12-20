import path from 'node:path';
import type { AuditReport, Severity } from '@passforai/passarch-core';

function toSarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

function toRelativeUri(file: string, baseDir: string): string {
  const rel = path.relative(baseDir, file);
  const target = rel && !rel.startsWith('..') ? rel : file;
  return target.replace(/\\/g, '/');
}

/**
 * Generates SARIF 2.1.0 output compatible with GitHub Code Scanning (addresses P1-9).
 */
export function formatAuditAsSarif(report: AuditReport, baseDir = process.cwd()): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];

  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: `${f.owaspMcp}: ${f.title}` },
        help: { text: f.remediation },
        properties: {
          tags: ['security', 'mcp', 'ai-agent', f.owaspMcp],
          precision: f.confidence === 'high_confidence' ? 'high' : 'medium',
        },
      });
    }

    const locations = f.location
      ? [
          {
            physicalLocation: {
              artifactLocation: { uri: toRelativeUri(f.location.file, baseDir) },
              region: {
                startLine: Math.max(1, f.location.startLine),
                startColumn: Math.max(1, f.location.startColumn),
                ...(f.location.endLine ? { endLine: Math.max(1, f.location.endLine) } : {}),
              },
            },
          },
        ]
      : [];

    results.push({
      ruleId: f.ruleId,
      level: toSarifLevel(f.severity),
      message: { text: `[${f.owaspMcp}] ${f.title}. ${f.detail} Remediation: ${f.remediation}` },
      locations,
      properties: {
        owaspMcp: f.owaspMcp,
        severity: f.severity,
        confidence: f.confidence,
        serverName: f.serverName,
      },
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Passarch',
            informationUri: 'https://passforai.org/passarch/',
            version: report.passarchVersion,
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}
