import type { AuditReport, Locale } from '@passforai/passarch-core';

function esc(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Generates a 100% self-contained single-file offline HTML report (`passarch audit --open`).
 * Aligns with PassForAI Quiet Observatory aesthetic + colorblind-safe semantic status tokens.
 * Zero external requests, zero CDN fonts, zero telemetry.
 */
export function renderOfflineAuditHtml(report: AuditReport, locale: Locale = 'en'): string {
  const isZh = locale === 'zh-Hant';
  const title = isZh ? 'Passarch 本地 AI Agent 安全體檢報告' : 'Passarch Local AI Agent Security Audit Report';

  const sevLabel = (sev: string) => {
    const map: Record<string, [string, string]> = {
      critical: ['CRIT', '嚴重'],
      high: ['HIGH', '高危'],
      medium: ['MED', '中危'],
      low: ['LOW', '低危'],
      info: ['INFO', '資訊'],
    };
    const pair = map[sev] ?? [sev.toUpperCase(), sev];
    return isZh ? pair[1] : pair[0];
  };

  const nutritionRows = report.nutritionLabels
    .map((n) => {
      const check = (b: boolean, yesLabel: string) =>
        b
          ? `<span class="cap-yes" aria-label="Yes">● ${esc(yesLabel)}</span>`
          : `<span class="cap-no" aria-label="No">—</span>`;
      return `<tr>
        <td><strong>${esc(n.serverName)}</strong><div class="meta">${esc(n.registryId ?? (isZh ? '啟發式推斷' : 'inferred'))} · ${esc(n.confidence)}</div></td>
        <td>${check(n.canIngestUntrustedContent, isZh ? '外部不可信' : 'Untrusted')}</td>
        <td>${check(n.canAccessPrivateData, isZh ? '敏感／私密' : 'Private')}</td>
        <td>${check(n.canSendExternalData, isZh ? '對外發送' : 'Egress')}</td>
        <td>${check(n.canExecuteCode, isZh ? '指令執行' : 'Exec')}</td>
        <td class="mono">~${n.estimatedTokensRange[0].toLocaleString()}–${n.estimatedTokensRange[1].toLocaleString()}</td>
        <td><span class="badge badge-${esc(n.riskBadge)}">${esc(n.riskBadge.toUpperCase())}</span></td>
      </tr>`;
    })
    .join('\n');

  const trifectaRows =
    report.trifectaPaths.length === 0
      ? `<p class="empty">${isZh ? '未偵測到跨工具致命三角（Lethal Trifecta）路徑。' : 'No Lethal Trifecta cross-tool paths detected.'}</p>`
      : `<ol class="path-list">${report.trifectaPaths
          .slice(0, 12)
          .map(
            (p) => `<li>
            <div class="path-flow">
              <span class="badge badge-${esc(p.severity)}">${esc(sevLabel(p.severity))}</span>
              <span class="leg leg-entry">${esc(p.untrustedEntry.serverName)} / ${esc(p.untrustedEntry.toolName)}</span>
              <span class="arrow">→</span>
              <span class="leg leg-sens">${esc(p.sensitiveAccess.serverName)} / ${esc(p.sensitiveAccess.toolName)}</span>
              <span class="arrow">→</span>
              <span class="leg leg-egress">${esc(p.egressOrExec.serverName)} / ${esc(p.egressOrExec.toolName)}</span>
            </div>
            <p class="path-desc">${esc(isZh ? p.explanationZh : p.explanationEn)}</p>
          </li>`,
          )
          .join('\n')}</ol>`;

  const findingRows =
    report.findings.length === 0
      ? `<p class="empty">${isZh ? '未發現靜態風險項目。' : 'No static findings reported.'}</p>`
      : report.findings
          .map(
            (f) => `<article class="finding">
          <div class="finding-head">
            <span class="badge badge-${esc(f.severity)}">${esc(sevLabel(f.severity))}</span>
            <span class="owasp">${esc(f.owaspMcp)}</span>
            <h3>${esc(isZh ? f.titleZh : f.title)}</h3>
          </div>
          <p>${esc(isZh ? f.detailZh : f.detail)}</p>
          <p class="remediation"><strong>${isZh ? '建議修復：' : 'Remediation: '}</strong>${esc(isZh ? f.remediationZh : f.remediation)}</p>
          ${f.location ? `<div class="meta mono">${esc(f.location.file)}:${f.location.startLine}:${f.location.startColumn}</div>` : ''}
        </article>`,
          )
          .join('\n');

  const uncoveredRows = report.uncovered
    .map((u) => `<li><strong>${esc(u.category)}</strong> — ${esc(isZh ? u.reasonZh : u.reasonEn)}</li>`)
    .join('\n');

  return `<!doctype html>
<html lang="${isZh ? 'zh-Hant' : 'en'}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="light dark" />
<title>${esc(title)}</title>
<style>
  :root {
    --bg: #FAF9F6; --surface: #F2F1EC; --ink: #141518; --ink-2: #4E535F; --ink-3: #595F6D;
    --rule: rgba(20,21,24,.12); --rule-strong: rgba(20,21,24,.24);
    --ocean: #005F94; --teal: #007569; --amber: #945308; --coral: #BD1F47;
    --sev-crit: #B42318; --sev-high: #C2410C; --sev-med: #9A5B00; --sev-low: #0369A1; --sev-info: #475569;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0B0D10; --surface: #12151A; --ink: #EFF1F5; --ink-2: #959CA8; --ink-3: #8D95A5;
      --rule: rgba(255,255,255,.11); --rule-strong: rgba(255,255,255,.22);
      --ocean: #63C5F2; --teal: #45D9C5; --amber: #FBB767; --coral: #FF7D9B;
      --sev-crit: #FCA5A5; --sev-high: #FDBA74; --sev-med: #FCD34D; --sev-low: #7DD3FC; --sev-info: #94A3B8;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--ink);
    font-family: "Plus Jakarta Sans", "Taipei Sans TC", "Noto Sans TC", "Microsoft JhengHei", system-ui, -apple-system, sans-serif;
    line-height: 1.65;
  }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 36px clamp(20px, 4vw, 48px) 64px; }
  header { display: grid; grid-template-columns: 1fr auto; gap: 24px; align-items: end; padding-bottom: 20px; border-bottom: 1px solid var(--rule-strong); }
  h1 { margin: 0; font-size: clamp(1.6rem, 2.8vw, 2.2rem); letter-spacing: -0.02em; line-height: 1.25; }
  .sub { margin: 8px 0 0; color: var(--ink-2); font-size: 0.95rem; }
  .grade-box { text-align: right; }
  .grade { font-size: 3rem; font-weight: 700; line-height: 1; letter-spacing: -0.03em; }
  .grade-A, .grade-B { color: var(--teal); }
  .grade-C { color: var(--amber); }
  .grade-D, .grade-F { color: var(--coral); }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 16px; padding: 20px 0; border-bottom: 1px solid var(--rule); }
  .stat-k { font-size: 0.8rem; color: var(--ink-3); }
  .stat-v { font-size: 1.35rem; font-weight: 600; margin-top: 2px; }
  section { padding: 28px 0; border-bottom: 1px solid var(--rule); }
  h2 { margin: 0 0 14px; font-size: 1.2rem; letter-spacing: -0.01em; }
  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
  th, td { text-align: left; padding: 10px 10px 10px 0; border-bottom: 1px solid var(--rule); vertical-align: top; }
  th { font-weight: 600; color: var(--ink-2); border-bottom: 1px solid var(--rule-strong); }
  .mono { font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }
  .meta { color: var(--ink-3); font-size: 0.8rem; margin-top: 2px; }
  .badge { display: inline-block; padding: 2px 7px; font-size: 0.74rem; font-weight: 700; border: 1px solid currentColor; letter-spacing: 0.03em; }
  .badge-critical, .badge-high { color: var(--sev-crit); }
  .badge-elevated, .badge-medium { color: var(--sev-med); }
  .badge-moderate, .badge-low { color: var(--sev-low); }
  .badge-info { color: var(--sev-info); }
  .owasp { font-weight: 600; color: var(--ocean); font-size: 0.82rem; }
  .cap-yes { color: var(--ink); font-weight: 500; }
  .cap-no { color: var(--ink-3); }
  .path-list { margin: 0; padding-left: 20px; }
  .path-list li { padding: 10px 0; border-bottom: 1px solid var(--rule); }
  .path-flow { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .leg { padding: 2px 8px; background: var(--surface); font-size: 0.84rem; }
  .arrow { color: var(--ink-3); }
  .path-desc { margin: 6px 0 0; color: var(--ink-2); font-size: 0.9rem; }
  .finding { padding: 14px 0; border-bottom: 1px solid var(--rule); }
  .finding-head { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
  .finding h3 { margin: 0; font-size: 1rem; }
  .remediation { color: var(--ink-2); font-size: 0.9rem; margin: 6px 0 0; }
  .uncovered { margin: 0; padding-left: 20px; color: var(--ink-2); font-size: 0.9rem; }
  .uncovered li { margin: 6px 0; }
  footer { padding-top: 20px; color: var(--ink-3); font-size: 0.82rem; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
  @media (max-width: 720px) { header { grid-template-columns: 1fr; } .grade-box { text-align: left; } table { display: block; overflow-x: auto; } }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>${esc(title)}</h1>
      <p class="sub">${isZh ? '100% 本機離線產生，零雲端上傳。對應標準：' : 'Generated 100% locally offline with zero cloud upload. Taxonomy: '}${esc(report.owaspTaxonomyVersion)}</p>
    </div>
    <div class="grade-box">
      <div class="grade grade-${esc(report.grade)}">${esc(report.grade)}</div>
      <div class="meta">${isZh ? '綜合分數' : 'Score'} ${report.score}/100</div>
    </div>
  </header>

  <div class="stats">
    <div><div class="stat-k">${isZh ? '掃描層級' : 'Scan Level'}</div><div class="stat-v">${esc(report.scanLevel)}</div></div>
    <div><div class="stat-k">${isZh ? '已啟用 MCP 伺服器' : 'Active MCP Servers'}</div><div class="stat-v">${report.serversCount}</div></div>
    <div><div class="stat-k">${isZh ? '嚴重 / 高危項目' : 'Critical / High'}</div><div class="stat-v">${report.summary.critical} / ${report.summary.high}</div></div>
    <div><div class="stat-k">${isZh ? '致命三角路徑' : 'Trifecta Paths'}</div><div class="stat-v">${report.trifectaPaths.length}</div></div>
    <div><div class="stat-k">${isZh ? '預估 Context Token 區間' : 'Estimated Context Tokens'}</div><div class="stat-v">~${report.tokenEstimate.minTokens.toLocaleString()}–${report.tokenEstimate.maxTokens.toLocaleString()}</div></div>
  </div>

  <section>
    <h2>${isZh ? 'AI 外掛權限營養標示（Permission Nutrition Labels）' : 'Permission Nutrition Labels'}</h2>
    <p class="sub">${esc(isZh ? report.tokenEstimate.caveatZh : report.tokenEstimate.caveatEn)}</p>
    <table>
      <thead>
        <tr>
          <th>${isZh ? '伺服器' : 'Server'}</th>
          <th>${isZh ? '不可信入口' : 'Untrusted In'}</th>
          <th>${isZh ? '敏感資料' : 'Private Data'}</th>
          <th>${isZh ? '對外發送' : 'Outbound'}</th>
          <th>${isZh ? '執行指令' : 'Code Exec'}</th>
          <th>${isZh ? '預估 Tokens' : 'Est. Tokens'}</th>
          <th>${isZh ? '風險分級' : 'Risk'}</th>
        </tr>
      </thead>
      <tbody>${nutritionRows || `<tr><td colspan="7">${isZh ? '未偵測到 MCP 伺服器。' : 'No MCP servers detected.'}</td></tr>`}</tbody>
    </table>
  </section>

  <section>
    <h2>${isZh ? '跨工具致命三角風險路徑（Lethal Trifecta）' : 'Lethal Trifecta Cross-Tool Paths'}</h2>
    ${trifectaRows}
  </section>

  <section>
    <h2>${isZh ? '風險項目與修復建議' : 'Findings & Remediation'}</h2>
    ${findingRows}
  </section>

  <section>
    <h2>${isZh ? '本報告未涵蓋清單（誠實揭露）' : 'Uncovered Scope (Explicit Blind-Spot Disclosure)'}</h2>
    <ul class="uncovered">${uncoveredRows}</ul>
  </section>

  <footer>
    <span>Passarch v${esc(report.passarchVersion)} by PassForAI Foundation (Apache-2.0)</span>
    <span class="mono">${esc(report.generatedAt)}</span>
  </footer>
</div>
</body>
</html>`;
}
