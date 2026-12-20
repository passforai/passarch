import type { AuditLogEntry, AuditReport, Locale, LockVerificationResult } from '@passforai/passarch-core';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
};

function paint(text: string, code: string, color: boolean): string {
  return color ? `${code}${text}${ANSI.reset}` : text;
}

export function formatAuditTerminal(report: AuditReport, options?: { lang?: Locale; color?: boolean }): string {
  const isZh = options?.lang === 'zh-Hant';
  const c = options?.color !== false;
  const lines: string[] = [];

  const gradeColor =
    report.grade === 'A' || report.grade === 'B'
      ? ANSI.green
      : report.grade === 'C'
        ? ANSI.yellow
        : ANSI.red;

  const gradeSummary =
    report.grade === 'N/A'
      ? `${report.grade} (${report.parseStatus ?? 'invalid'})`
      : `${report.grade} (${report.score}/100)`;

  lines.push(
    paint(
      isZh ? 'Passarch 本地 AI Agent 安全體檢報告（100% 離線）' : 'Passarch Local AI Agent Security Audit (100% Offline)',
      ANSI.bold,
      c,
    ),
  );
  lines.push(
    `${isZh ? '評級' : 'Grade'}: ${paint(gradeSummary, `${ANSI.bold}${gradeColor}`, c)}  |  ` +
      `${isZh ? '伺服器' : 'Servers'}: ${report.serversCount}  |  ` +
      `${isZh ? '致命三角路徑' : 'Trifecta'}: ${report.trifectaPaths.length}  |  ` +
      `${isZh ? '預估 Tokens' : 'Est. Tokens'}: ~${report.tokenEstimate.minTokens.toLocaleString()}-${report.tokenEstimate.maxTokens.toLocaleString()}`,
  );
  lines.push(
    paint(
      `${isZh ? '嚴重' : 'Critical'}=${report.summary.critical}  ${isZh ? '高危' : 'High'}=${report.summary.high}  ` +
        `${isZh ? '中危' : 'Medium'}=${report.summary.medium}  ${isZh ? '低危' : 'Low'}=${report.summary.low}  ` +
        `${isZh ? '掃描層級' : 'Level'}=${report.scanLevel}`,
      ANSI.dim,
      c,
    ),
  );
  lines.push('');

  if (report.nutritionLabels.length > 0) {
    lines.push(paint(isZh ? '【權限營養標示】' : '[Permission Nutrition Labels]', ANSI.bold, c));
    for (const n of report.nutritionLabels) {
      const caps: string[] = [];
      if (n.canIngestUntrustedContent) caps.push(isZh ? '不可信入口' : 'untrusted-in');
      if (n.canAccessPrivateData) caps.push(isZh ? '敏感資料' : 'private-data');
      if (n.canSendExternalData) caps.push(isZh ? '對外發送' : 'egress');
      if (n.canExecuteCode) caps.push(isZh ? '執行指令' : 'code-exec');
      const capStr = caps.length > 0 ? caps.join(', ') : isZh ? '唯讀／低風險' : 'read-only/low';
      lines.push(
        `  - ${paint(n.serverName, ANSI.bold, c)} [${n.riskBadge.toUpperCase()}] (${capStr}) ~${n.estimatedTokensRange[0]}-${n.estimatedTokensRange[1]} tok`,
      );
    }
    lines.push('');
  }

  if (report.findings.length > 0) {
    lines.push(paint(isZh ? '【風險項目】' : '[Findings]', ANSI.bold, c));
    for (const f of report.findings) {
      const sevCol =
        f.severity === 'critical' || f.severity === 'high'
          ? ANSI.red
          : f.severity === 'medium'
            ? ANSI.yellow
            : ANSI.cyan;
      lines.push(
        `  ${paint(`[${f.severity.toUpperCase()}]`, sevCol, c)} ${paint(f.owaspMcp, ANSI.cyan, c)} ${isZh ? f.titleZh : f.title}`,
      );
      lines.push(`      ${isZh ? f.detailZh : f.detail}`);
      lines.push(paint(`      Fix: ${isZh ? f.remediationZh : f.remediation}`, ANSI.dim, c));
    }
    lines.push('');
  }

  lines.push(paint(isZh ? '【未涵蓋範圍（誠實揭露）】' : '[Uncovered Scope]', ANSI.bold, c));
  for (const u of report.uncovered) {
    lines.push(`  - ${u.category}: ${isZh ? u.reasonZh : u.reasonEn}`);
  }

  return lines.join('\n');
}

export function formatLockVerifyTerminal(res: LockVerificationResult, color = true): string {
  if (res.valid) {
    return paint(`OK: All ${res.unchangedCount} pinned tool definitions match passarch.lock.json.`, ANSI.green, color);
  }
  const lines = [
    paint(`DRIFT DETECTED: ${res.diffs.length} change(s) found (${res.unchangedCount} unchanged).`, ANSI.red, color),
  ];
  for (const d of res.diffs) {
    lines.push(`  [${d.severity.toUpperCase()}] ${d.serverName}/${d.toolName} (${d.changeType}): ${d.detail}`);
  }
  return lines.join('\n');
}

export function formatLogsTerminal(entries: AuditLogEntry[], color = true): string {
  if (entries.length === 0) return 'No Passarch runtime audit logs found.';
  const lines: string[] = [];
  for (const e of entries) {
    const col =
      e.effectiveAction === 'deny'
        ? ANSI.red
        : e.effectiveAction === 'confirm' || e.action === 'observe_flag'
          ? ANSI.yellow
          : ANSI.green;
    lines.push(
      `${paint(e.timestamp, ANSI.dim, color)} ${paint(`[${e.action.toUpperCase()}]`, col, color)} ` +
        `(${e.source}) ${e.serverName}/${e.toolName}${e.owaspMcp ? ` ${e.owaspMcp}` : ''}`,
    );
    lines.push(`  Reason: ${e.reason}`);
    if (e.causalChain.length > 0) {
      for (const step of e.causalChain) {
        lines.push(paint(`    -> [${step.kind}] ${step.summary}`, ANSI.dim, color));
      }
    }
  }
  return lines.join('\n');
}
