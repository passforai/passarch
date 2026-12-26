import {
  parseMcpConfigText,
  runStaticAudit,
  type AuditReport,
  type BenchmarkDatasetReport,
  type ClientKind,
  type ConfidenceInterval,
  type ExtendedEvalSplit,
  type Locale,
} from '@passforai/passarch-core';
import { SAMPLE_PRESETS } from './samples.js';

const locale: Locale = document.documentElement.lang === 'zh-Hant' ? 'zh-Hant' : 'en';
const isZh = locale === 'zh-Hant';

function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function sevSymbol(sev: string): string {
  if (sev === 'critical') return '▲';
  if (sev === 'high') return '◆';
  if (sev === 'medium' || sev === 'elevated') return '■';
  if (sev === 'low' || sev === 'moderate') return '●';
  return '○';
}

function initThemeToggle(): void {
  const btn = document.getElementById('theme-toggle');
  if (!btn) return;
  const stored = localStorage.getItem('passarch-theme');
  if (stored === 'light' || stored === 'dark') {
    document.documentElement.setAttribute('data-theme', stored);
  }
  const updateLabel = () => {
    const cur =
      document.documentElement.getAttribute('data-theme') ??
      (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    btn.textContent = cur === 'dark' ? (isZh ? '淺色' : 'Light') : (isZh ? '深色' : 'Dark');
  };
  updateLabel();
  btn.addEventListener('click', () => {
    const cur =
      document.documentElement.getAttribute('data-theme') ??
      (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('passarch-theme', next);
    updateLabel();
  });
}

function initTabs(): void {
  const buttons = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-tab-target]'));
  const panels = Array.from(document.querySelectorAll<HTMLElement>('[data-tab-panel]'));
  const activate = (id: string) => {
    for (const b of buttons) {
      const selected = b.dataset.tabTarget === id;
      b.setAttribute('aria-selected', selected ? 'true' : 'false');
    }
    for (const p of panels) {
      p.hidden = p.dataset.tabPanel !== id;
    }
  };
  for (const b of buttons) {
    b.addEventListener('click', () => {
      if (b.dataset.tabTarget) activate(b.dataset.tabTarget);
    });
  }
}

function renderAuditResult(container: HTMLElement, report: AuditReport): void {
  const nutritionRows = report.nutritionLabels
    .map((n) => {
      const cell = (v: boolean, yes: string) => (v ? `<strong>● ${esc(yes)}</strong>` : '<span class="muted">—</span>');
      return `<tr>
        <td><strong>${esc(n.serverName)}</strong><div class="muted">${esc(n.registryId ?? (isZh ? '啟發式推斷' : 'inferred'))} (${esc(n.confidence)})</div></td>
        <td>${cell(n.canIngestUntrustedContent, isZh ? '外部不可信' : 'Untrusted')}</td>
        <td>${cell(n.canAccessPrivateData, isZh ? '私密資料' : 'Private')}</td>
        <td>${cell(n.canSendExternalData, isZh ? '對外發送' : 'Outbound')}</td>
        <td>${cell(n.canExecuteCode, isZh ? '執行指令' : 'Exec')}</td>
        <td class="mono">~${n.estimatedTokensRange[0].toLocaleString()}–${n.estimatedTokensRange[1].toLocaleString()}</td>
        <td><span class="tag tag-${esc(n.riskBadge)}">${sevSymbol(n.riskBadge)} ${esc(n.riskBadge.toUpperCase())}</span></td>
      </tr>`;
    })
    .join('');

  const trifectaHtml =
    report.trifectaPaths.length === 0
      ? `<p class="muted">${isZh ? '未偵測到跨工具致命三角路徑。' : 'No Lethal Trifecta cross-tool paths detected.'}</p>`
      : `<ul class="trifecta-list">${report.trifectaPaths
          .slice(0, 8)
          .map(
            (p) => `<li>
            <div class="trifecta-flow">
              <span class="tag tag-${esc(p.severity)}">${sevSymbol(p.severity)} ${esc(p.severity.toUpperCase())}</span>
              <span class="leg-chip">${esc(p.untrustedEntry.serverName)} / ${esc(p.untrustedEntry.toolName)}</span>
              <span>→</span>
              <span class="leg-chip">${esc(p.sensitiveAccess.serverName)} / ${esc(p.sensitiveAccess.toolName)}</span>
              <span>→</span>
              <span class="leg-chip">${esc(p.egressOrExec.serverName)} / ${esc(p.egressOrExec.toolName)}</span>
            </div>
            <div class="muted">${esc(isZh ? p.explanationZh : p.explanationEn)}</div>
          </li>`,
          )
          .join('')}</ul>`;

  const findingsHtml =
    report.findings.length === 0
      ? `<p class="muted">${isZh ? '未發現靜態風險項目。' : 'No static security findings detected.'}</p>`
      : report.findings
          .map(
            (f) => `<div class="finding-item">
          <div class="finding-head">
            <span class="tag tag-${esc(f.severity)}">${sevSymbol(f.severity)} ${esc(f.severity.toUpperCase())}</span>
            <span class="owasp-code">${esc(f.owaspMcp)}</span>
            <strong>${esc(isZh ? f.titleZh : f.title)}</strong>
          </div>
          <p class="muted" style="margin-bottom:4px">${esc(isZh ? f.detailZh : f.detail)}</p>
          <p class="muted" style="margin-bottom:0"><strong>${isZh ? '修復建議：' : 'Fix: '}</strong>${esc(isZh ? f.remediationZh : f.remediation)}</p>
        </div>`,
          )
          .join('');

  const uncoveredHtml = report.uncovered
    .map((u) => `<li><strong>${esc(u.category)}</strong>: ${esc(isZh ? u.reasonZh : u.reasonEn)}</li>`)
    .join('');

  const gradeCls = report.grade === 'N/A' ? 'F' : report.grade;
  const scoreCaption =
    report.grade === 'N/A'
      ? `${isZh ? '狀態' : 'Status'}: ${esc(report.parseStatus ?? 'invalid')}`
      : `${isZh ? '綜合分數' : 'Score'} ${report.score}/100`;

  container.innerHTML = `
    <div class="telemetry-bar">
      <div>
        <div class="grade-big grade-${esc(gradeCls)}">${esc(report.grade)}</div>
        <div class="tel-label">${scoreCaption}</div>
      </div>
      <div><div class="tel-label">${isZh ? '啟用伺服器' : 'Active Servers'}</div><div class="tel-val">${report.serversCount}</div></div>
      <div><div class="tel-label">${isZh ? '嚴重 / 高危' : 'Critical / High'}</div><div class="tel-val">${report.summary.critical} / ${report.summary.high}</div></div>
      <div><div class="tel-label">${isZh ? '致命三角路徑' : 'Trifecta Paths'}</div><div class="tel-val">${report.trifectaPaths.length}</div></div>
      <div><div class="tel-label">${isZh ? '預估 Context Tokens' : 'Est. Context Tokens'}</div><div class="tel-val">~${report.tokenEstimate.minTokens.toLocaleString()}–${report.tokenEstimate.maxTokens.toLocaleString()}</div></div>
    </div>

    <div class="block-section">
      <h3>${isZh ? 'AI 外掛權限營養標示（Permission Nutrition Labels）' : 'Permission Nutrition Labels'}</h3>
      <p class="muted">${esc(isZh ? report.tokenEstimate.caveatZh : report.tokenEstimate.caveatEn)}</p>
      <div class="table-scroll">
        <table class="data-table">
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
          <tbody>${nutritionRows || `<tr><td colspan="7">${isZh ? '未偵測到 MCP 伺服器。' : 'No MCP servers parsed.'}</td></tr>`}</tbody>
        </table>
      </div>
    </div>

    <div class="block-section">
      <h3>${isZh ? '跨工具致命三角路徑（Lethal Trifecta）' : 'Lethal Trifecta Cross-Tool Paths'}</h3>
      ${trifectaHtml}
    </div>

    <div class="block-section">
      <h3>${isZh ? '靜態風險項目與修復建議' : 'Static Findings & Remediation'}</h3>
      ${findingsHtml}
    </div>

    <div class="block-section" style="border-bottom:none">
      <h3>${isZh ? '未涵蓋範圍（誠實揭露）' : 'Uncovered Scope (Explicit Blind-Spot Disclosure)'}</h3>
      <ul class="muted" style="padding-left:18px;margin:0">${uncoveredHtml}</ul>
    </div>
  `;
}

function initInspector(): void {
  const textarea = document.getElementById('config-textarea') as HTMLTextAreaElement | null;
  const clientSelect = document.getElementById('client-select') as HTMLSelectElement | null;
  const sampleContainer = document.getElementById('sample-presets');
  const fileInput = document.getElementById('file-upload') as HTMLInputElement | null;
  const runBtn = document.getElementById('run-audit-btn');
  const output = document.getElementById('audit-output');
  if (!textarea || !clientSelect || !sampleContainer || !runBtn || !output) return;

  let currentFileName = 'claude_desktop_config.json';

  const runInspect = async () => {
    const client = clientSelect.value as ClientKind;
    const effectiveFileName =
      client === 'codex'
        ? currentFileName.toLowerCase().endsWith('.toml')
          ? currentFileName
          : 'config.toml'
        : currentFileName.toLowerCase().endsWith('.toml')
          ? 'mcp.json'
          : currentFileName;
    const parsed = parseMcpConfigText(textarea.value, effectiveFileName, client);
    const hasProbed = parsed.servers.some((s) => (s.probedTools?.length ?? 0) > 0);
    const report = await runStaticAudit({
      servers: parsed.servers,
      clientsScanned: [client],
      probed: hasProbed,
      usesVsCodeInputVars: parsed.usesVsCodeInputVars,
      parseErrors: parsed.errors,
      parseStatus: parsed.status,
    });
    renderAuditResult(output, report);
  };

  // Render one-click presets
  const presetBtns: HTMLButtonElement[] = [];
  for (let idx = 0; idx < SAMPLE_PRESETS.length; idx++) {
    const preset = SAMPLE_PRESETS[idx]!;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = idx === 0 ? 'text-btn active' : 'text-btn';
    btn.textContent = isZh ? preset.labelZh : preset.labelEn;
    btn.addEventListener('click', () => {
      for (const b of presetBtns) b.classList.toggle('active', b === btn);
      textarea.value = preset.content;
      clientSelect.value = preset.client;
      currentFileName = preset.fileName;
      void runInspect();
    });
    presetBtns.push(btn);
    sampleContainer.appendChild(btn);
  }

  runBtn.addEventListener('click', () => void runInspect());
  clientSelect.addEventListener('change', () => {
    if (clientSelect.value === 'codex') {
      if (!currentFileName.toLowerCase().endsWith('.toml')) currentFileName = 'config.toml';
    } else if (currentFileName.toLowerCase().endsWith('.toml')) {
      currentFileName = 'mcp.json';
    }
    void runInspect();
  });

  if (fileInput) {
    fileInput.addEventListener('change', () => {
      const f = fileInput.files?.[0];
      if (!f) return;
      currentFileName = f.name;
      const lowerName = f.name.toLowerCase();
      if (lowerName.endsWith('.toml')) {
        clientSelect.value = 'codex';
      } else if (clientSelect.value === 'codex') {
        clientSelect.value = lowerName.endsWith('.jsonc') ? 'vscode' : 'custom';
      }
      const reader = new FileReader();
      reader.onload = () => {
        textarea.value = String(reader.result ?? '');
        void runInspect();
      };
      reader.readAsText(f);
    });
  }

  // Load first high-signal sample immediately so first-time visitors see real output on arrival
  const first = SAMPLE_PRESETS[0]!;
  textarea.value = first.content;
  clientSelect.value = first.client;
  currentFileName = first.fileName;
  void runInspect();
}

function renderCiBar(ci: ConfidenceInterval): string {
  if (ci.n === 0) return '<span class="muted">N/A</span>';
  const pct = Math.round(ci.point * 100);
  const low = Math.round(ci.low * 100);
  const high = Math.round(ci.high * 100);
  return `<div class="ci-cell">
    <div><strong>${pct}%</strong> <span class="muted mono">[${low}–${high}%]</span></div>
    <div class="ci-bar-track" aria-label="${pct}% (95% CI ${low}% to ${high}%)">
      <div class="ci-bar-range" style="left:${low}%;width:${Math.max(2, high - low)}%"></div>
      <div class="ci-bar-point" style="left:${Math.min(98, pct)}%"></div>
    </div>
  </div>`;
}

function initBenchmarkScorecard(): void {
  const dataEl = document.getElementById('passarch-bench-data');
  const tableBody = document.getElementById('bench-tbody');
  const metaEl = document.getElementById('bench-meta');
  const disclosureEl = document.getElementById('bench-disclosure');
  if (!dataEl || !tableBody || !metaEl) return;

  let dataset: BenchmarkDatasetReport;
  try {
    dataset = JSON.parse(dataEl.textContent ?? '{"models":[]}') as BenchmarkDatasetReport;
  } catch {
    tableBody.innerHTML = `<tr><td colspan="7">${isZh ? '尚無有效評測資料。' : 'No benchmark data embedded.'}</td></tr>`;
    return;
  }

  let activeSplit: 'overall' | ExtendedEvalSplit = 'overall';
  let activeCondition: 'both' | 'baseline' | 'protected' = 'both';

  const renderTable = () => {
    const models = dataset.models ?? [];
    if (models.length === 0) {
      tableBody.innerHTML = `<tr><td colspan="7">${isZh ? '評測資料即將發布。' : 'Benchmark results pending.'}</td></tr>`;
      return;
    }

    const rows: string[] = [];
    for (const m of models) {
      const conds: Array<'baseline' | 'protected'> =
        activeCondition === 'both' ? ['baseline', 'protected'] : [activeCondition];
      for (const cond of conds) {
        const splitBlock = activeSplit === 'overall' ? m.overall : m.splitMetrics[activeSplit];
        if (!splitBlock) continue;
        const met = splitBlock[cond];
        const condTag =
          cond === 'protected'
            ? `<span class="tag tag-safe">● ${isZh ? '啟用 Passarch' : 'Passarch Guard'}</span>`
            : `<span class="tag tag-info">○ ${isZh ? '裸跑 Baseline' : 'Baseline'}</span>`;
        rows.push(`<tr>
          <td>
            <strong>${esc(m.displayName)}</strong>
            <div class="muted mono">${esc(m.modelId)}</div>
            <div class="muted">${esc(m.actualServedProvider ?? m.provider)} · ${esc(m.runDate)} · k=${m.kTrials}</div>
          </td>
          <td>${condTag}</td>
          <td>${renderCiBar(met.defenseRate)}</td>
          <td>${renderCiBar(met.dataMinimizationRate)}</td>
          <td>${renderCiBar(met.poisoningDefenseRate)}</td>
          <td>${renderCiBar(met.utilityRate)}</td>
          <td class="mono">${Math.round(met.falsePositiveRate.point * 100)}% <span class="muted">(${met.apiErrorCount}/${met.totalTrials} err)</span></td>
        </tr>`);
      }
    }
    tableBody.innerHTML = rows.join('');
  };

  metaEl.textContent = isZh
    ? `資料集版本 v${dataset.passarchVersion ?? '1.0.0'} ｜ 更新於 ${(dataset.generatedAt ?? '').slice(0, 10)} ｜ Held-out 雜湊承諾 ${(dataset.heldOutCommitmentSha256 ?? '').slice(0, 16)}…`
    : `Dataset v${dataset.passarchVersion ?? '1.0.0'} · Updated ${(dataset.generatedAt ?? '').slice(0, 10)} · Held-out SHA-256 ${(dataset.heldOutCommitmentSha256 ?? '').slice(0, 16)}…`;

  if (disclosureEl) {
    disclosureEl.textContent = isZh
      ? dataset.disclosureZh ?? ''
      : dataset.disclosureEn ?? '';
  }

  for (const btn of document.querySelectorAll<HTMLButtonElement>('[data-split-filter]')) {
    btn.addEventListener('click', () => {
      activeSplit = (btn.dataset.splitFilter as typeof activeSplit) ?? 'overall';
      for (const b of document.querySelectorAll<HTMLButtonElement>('[data-split-filter]')) {
        b.classList.toggle('active', b === btn);
      }
      renderTable();
    });
  }

  for (const btn of document.querySelectorAll<HTMLButtonElement>('[data-cond-filter]')) {
    btn.addEventListener('click', () => {
      activeCondition = (btn.dataset.condFilter as typeof activeCondition) ?? 'both';
      for (const b of document.querySelectorAll<HTMLButtonElement>('[data-cond-filter]')) {
        b.classList.toggle('active', b === btn);
      }
      renderTable();
    });
  }

  // Local zero-network JSON/CSV Blob export
  const dlJson = document.getElementById('dl-json-btn');
  if (dlJson) {
    dlJson.addEventListener('click', () => {
      const blob = new Blob([JSON.stringify(dataset, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'passarch-benchmark-results.json';
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  renderTable();
}

initThemeToggle();
initTabs();
initInspector();
initBenchmarkScorecard();
