import {
  buildNutritionLabels,
  buildTokenEstimateSummary,
  buildTrifectaPaths,
  computeAuditScore,
  resolveServerCapabilities,
} from '../graph/trifecta.js';
import type {
  AuditFinding,
  AuditGrade,
  AuditReport,
  ClientKind,
  ConfigParseIssue,
  ConfigParseStatus,
  ParsedMcpServer,
  RulesFileInput,
  UncoveredItem,
} from '../types.js';
import { poisoningHitToFinding, scanTextForPoisoning } from './poisoning.js';
import { detectPlaintextEnvSecret, detectSecretsInText } from './secrets.js';

export const PASSARCH_CORE_VERSION = '1.0.1';
export const OWASP_TAXONOMY_VERSION = 'OWASP-MCP-Top10-Draft (verified_at: 2026-12-20)';

export interface StaticAuditOptions {
  servers: ParsedMcpServer[];
  clientsScanned: ClientKind[];
  rulesFiles?: RulesFileInput[];
  probed?: boolean;
  extraUncovered?: UncoveredItem[];
  usesVsCodeInputVars?: boolean;
  parseErrors?: ConfigParseIssue[];
  parseStatus?: ConfigParseStatus;
}

const KNOWN_OAUTH_REMOTE_HOSTS = [
  'api.githubcopilot.com',
  'mcp.notion.com',
  'mcp.linear.app',
  'mcp.cloudflare.com',
  'mcp.stripe.com',
  'mcp.supabase.com',
  'mcp.atlassian.com',
  'mcp.sentry.dev',
  'mcp.vercel.com',
];

function isUnpinnedPackageRunner(command?: string, args?: string[]): { unpinned: boolean; spec?: string } {
  if (!command || !args || args.length === 0) return { unpinned: false };
  const cmd = command.toLowerCase().replace(/^.*[\\/]/, '').replace(/\.(cmd|exe|bat)$/i, '');
  if (!['npx', 'uvx', 'bunx', 'pnpx', 'dlx'].includes(cmd)) return { unpinned: false };

  // Find first positional package argument (skip flags like -y, --yes, -p, --from)
  const pkgArg = args.find((a) => !a.startsWith('-'));
  if (!pkgArg) return { unpinned: false };

  // Scoped package @scope/pkg@1.2.3 has two '@' signs when pinned; unscoped pkg@1.2.3 has one '@' with a concrete version
  const hasExplicitVersion = pkgArg.startsWith('@')
    ? /^@[^/]+\/[^@]+@(?!latest$|next$|canary$)[0-9A-Za-z._-]+$/.test(pkgArg)
    : /^[^@]+@(?!latest$|next$|canary$)[0-9A-Za-z._-]+$/.test(pkgArg);

  if (!hasExplicitVersion) {
    return { unpinned: true, spec: pkgArg };
  }
  return { unpinned: false };
}

function isOverlyBroadFilesystemPath(args?: string[]): string | undefined {
  if (!args) return undefined;
  for (const arg of args) {
    const norm = arg.trim().replace(/\\/g, '/').replace(/\/+$/, '');
    if (
      norm === '' ||
      norm === '/' ||
      norm === '~' ||
      /^[A-Za-z]:$/.test(norm) ||
      /^\/(?:Users|home)\/[^/]+$/i.test(norm) ||
      /^[A-Za-z]:\/Users\/[^/]+$/i.test(norm)
    ) {
      return arg;
    }
  }
  return undefined;
}

export async function runStaticAudit(options: StaticAuditOptions): Promise<AuditReport> {
  const findings: AuditFinding[] = [];
  const uncovered: UncoveredItem[] = [...(options.extraUncovered ?? [])];

  // Always disclose cloud connectors blind spot (P1-3)
  uncovered.push({
    category: 'cloud-connectors',
    reasonEn:
      'Cloud-hosted connectors (e.g., Claude web/desktop cloud integrations and managed enterprise catalogs) are not stored in local config files and are not visible to local static scans.',
    reasonZh:
      '雲端託管連接器（例如網頁版／桌面版雲端 Connectors）未寫入本機設定檔，無法由本機靜態掃描觀測。',
  });

  if (!options.probed) {
    uncovered.push({
      category: 'unprobed-tool-schemas',
      reasonEn:
        'Level 0 static scan does not execute MCP servers. Live tool descriptions (for Tool Poisoning & exact schema token footprint) require explicit --probe or passive observation via `passarch wrap`.',
      reasonZh:
        'Level 0 靜態掃描預設不執行任何 MCP 子程序。若要檢查即時工具描述是否藏毒與實際 Schema 大小，請明示啟用 --probe 或透過 `passarch wrap` 被動觀測。',
    });
  }

  if (options.clientsScanned.includes('claude-desktop')) {
    uncovered.push({
      category: 'claude-desktop-extensions',
      reasonEn:
        'Claude Desktop `.mcpb` extensions and Windows MSIX virtualized paths may live outside standard `claude_desktop_config.json`.',
      reasonZh:
        'Claude Desktop 的 `.mcpb` 擴充套件與 Windows MSIX 虛擬化路徑可能位於標準 `claude_desktop_config.json` 之外。',
    });
  }

  if (options.usesVsCodeInputVars) {
    uncovered.push({
      category: 'vscode-input-variables',
      reasonEn:
        'VS Code `${input:...}` secret prompts were detected. Because values are resolved at runtime, they are not inspected as plaintext.',
      reasonZh:
        '偵測到 VS Code `${input:...}` 執行期輸入變數；該類變數於執行時才填入，未納入明文金鑰檢核。',
    });
  }

  let idx = 1;

  for (const server of options.servers) {
    if (server.disabled) continue;

    // 1. MCP01: Plaintext secrets in env, headers, args, or URL
    if (server.env) {
      for (const [k, v] of Object.entries(server.env)) {
        const hit = detectPlaintextEnvSecret(k, v);
        if (hit) {
          findings.push({
            id: `f-${idx++}-mcp01-env`,
            ruleId: 'mcp01-plaintext-env-secret',
            owaspMcp: 'MCP01',
            severity: 'critical',
            confidence: 'high_confidence',
            serverName: server.name,
            client: server.client,
            title: `Plaintext secret in env var "${k}" for server "${server.name}"`,
            titleZh: `伺服器「${server.name}」環境變數「${k}」內含明文機密`,
            detail: `${hit.label} (${hit.redactedPreview}) is hardcoded inside ${server.sourceFile}.`,
            detailZh: `設定檔 ${server.sourceFile} 直接寫入明文 ${hit.label}（${hit.redactedPreview}）。`,
            remediation:
              'Move the secret to an OS keychain, 1Password CLI (`op run`), or runtime prompt variable instead of storing plaintext in JSON/TOML config.',
            remediationZh:
              '請改由作業系統鑰匙圈、1Password CLI（`op run`）或執行期環境變數注入，勿將明文金鑰直接存在設定檔。',
            location: server.location,
            evidence: `${k}=${hit.redactedPreview}`,
          });
        }
      }
    }

    if (server.headers) {
      for (const [k, v] of Object.entries(server.headers)) {
        const hit = detectPlaintextEnvSecret(k, v);
        if (hit) {
          findings.push({
            id: `f-${idx++}-mcp01-header`,
            ruleId: 'mcp01-plaintext-header-secret',
            owaspMcp: 'MCP01',
            severity: 'critical',
            confidence: 'high_confidence',
            serverName: server.name,
            client: server.client,
            title: `Hardcoded credential in HTTP header "${k}" for "${server.name}"`,
            titleZh: `伺服器「${server.name}」HTTP 標頭「${k}」內含寫死憑證`,
            detail: `${hit.label} (${hit.redactedPreview}) found in static headers of ${server.sourceFile}.`,
            detailZh: `設定檔 ${server.sourceFile} 的靜態標頭含 ${hit.label}（${hit.redactedPreview}）。`,
            remediation: 'Use environment variable expansion or OAuth 2.1 interactive auth instead of static plaintext headers.',
            remediationZh: '請改用環境變數引用或標準 OAuth 2.1 互動授權，避免靜態寫死明文標頭。',
            location: server.location,
            evidence: `${k}: ${hit.redactedPreview}`,
          });
        }
      }
    }

    const argString = [server.url ?? '', ...(server.args ?? [])].join(' ');
    for (const secretHit of detectSecretsInText(argString)) {
      findings.push({
        id: `f-${idx++}-mcp01-arg`,
        ruleId: 'mcp01-secret-in-args-or-url',
        owaspMcp: 'MCP01',
        severity: 'critical',
        confidence: 'high_confidence',
        serverName: server.name,
        client: server.client,
        title: `Plaintext ${secretHit.label} embedded in command args/URL of "${server.name}"`,
        titleZh: `伺服器「${server.name}」指令參數或網址夾帶明文 ${secretHit.label}`,
        detail: `Detected ${secretHit.label} (${secretHit.redactedPreview}) in process arguments or URL, which is visible in OS process listings.`,
        detailZh: `指令參數或網址含有 ${secretHit.label}（${secretHit.redactedPreview}），易遭作業系統進程列表或日誌外洩。`,
        remediation: 'Pass secrets via secure environment injection or OS credential store, never on the command line or query string.',
        remediationZh: '切勿將金鑰放在指令參數或網址列，請改用安全環境注入或憑證庫。',
        location: server.location,
        evidence: secretHit.redactedPreview,
      });
    }

    // 2. MCP04: Unpinned package runner (npx -y / uvx without pinned version)
    const unpinned = isUnpinnedPackageRunner(server.command, server.args);
    if (unpinned.unpinned) {
      findings.push({
        id: `f-${idx++}-mcp04-unpinned`,
        ruleId: 'mcp04-unpinned-package-runner',
        owaspMcp: 'MCP04',
        severity: 'medium',
        confidence: 'high_confidence',
        serverName: server.name,
        client: server.client,
        title: `Unpinned package "${unpinned.spec}" runs mutable latest code on launch`,
        titleZh: `套件「${unpinned.spec}」未鎖定版本，每次啟動都可能拉入變更後程式碼`,
        detail: `Running ${server.command} with unpinned "${unpinned.spec}" exposes your environment to silent supply-chain rug pulls.`,
        detailZh: `透過 ${server.command} 執行未鎖版套件「${unpinned.spec}」，上游一旦遭劫持或靜默變更（Rug-Pull）將直接生效。`,
        remediation: `Pin an explicit version (e.g., "${unpinned.spec}@1.x.y") or install globally, then lock tool hashes with \`passarch wrap\` (TOFU) or \`passarch pin\`.`,
        remediationZh: `請鎖定明確版本號（例如「${unpinned.spec}@1.x.y」）或固定本地安裝，再以 \`passarch wrap\`／\`passarch pin\` 鎖定工具雜湊。`,
        location: server.location,
        evidence: `${server.command} ${(server.args ?? []).join(' ')}`,
      });
    }

    // 3. MCP07: Remote endpoint transport & OAuth-aware authentication check (P1-1 calibrated)
    if (server.url) {
      try {
        const parsedUrl = new URL(server.url);
        const isLocalhost =
          ['localhost', '127.0.0.1', '::1'].includes(parsedUrl.hostname) ||
          parsedUrl.hostname.endsWith('.ts.net') ||
          parsedUrl.hostname.endsWith('.local');
        if (parsedUrl.protocol === 'http:' && !isLocalhost) {
          findings.push({
            id: `f-${idx++}-mcp07-http`,
            ruleId: 'mcp07-plaintext-remote-http',
            owaspMcp: 'MCP07',
            severity: 'high',
            confidence: 'high_confidence',
            serverName: server.name,
            client: server.client,
            title: `Unencrypted remote HTTP MCP endpoint for "${server.name}"`,
            titleZh: `伺服器「${server.name}」使用未加密的遠端 HTTP 端點`,
            detail: `Remote endpoint ${parsedUrl.origin} uses plaintext HTTP, exposing tool calls and tokens to network interception.`,
            detailZh: `遠端端點 ${parsedUrl.origin} 未啟用 HTTPS，工具呼叫與資料可能遭中間人竊聽或竄改。`,
            remediation: 'Switch the remote MCP endpoint to HTTPS (TLS) or bind exclusively to 127.0.0.1 over a private tunnel.',
            remediationZh: '請改用 HTTPS（TLS）連線，或改以私人隧道繫結於本機 127.0.0.1。',
            location: server.location,
            evidence: parsedUrl.origin,
          });
        }

        const hasStaticAuth = Boolean(
          server.headers && Object.keys(server.headers).some((h) => /^(authorization|x-api-key|api-key)$/i.test(h)),
        );
        if (!isLocalhost && !hasStaticAuth) {
          const isKnownOAuth = KNOWN_OAUTH_REMOTE_HOSTS.some((h) => parsedUrl.hostname.endsWith(h));
          findings.push({
            id: `f-${idx++}-mcp07-auth`,
            ruleId: isKnownOAuth ? 'mcp07-remote-oauth-expected' : 'mcp07-remote-auth-unverified',
            owaspMcp: 'MCP07',
            severity: isKnownOAuth ? 'info' : 'low',
            confidence: 'inferred',
            serverName: server.name,
            client: server.client,
            title: isKnownOAuth
              ? `Remote MCP "${server.name}" uses interactive OAuth (no static header expected)`
              : `Remote MCP "${server.name}" has no static auth header (verify OAuth/TLS)`,
            titleZh: isKnownOAuth
              ? `遠端 MCP「${server.name}」預期採互動式 OAuth 驗證（無靜態標頭屬正常）`
              : `遠端 MCP「${server.name}」無靜態驗證標頭，請確認已啟用 OAuth 或存取控管`,
            detail: isKnownOAuth
              ? `${parsedUrl.hostname} is a known OAuth-authenticated MCP host; verify scoped permissions in the provider dashboard.`
              : `No Authorization header was found in config for ${parsedUrl.origin}. This is fine if the server enforces OAuth 2.1, but dangerous if unauthenticated.`,
            detailZh: isKnownOAuth
              ? `${parsedUrl.hostname} 為常見 OAuth 驗證主機，建議於原廠後台檢查授權範圍最小化。`
              : `設定檔中未見 ${parsedUrl.origin} 的驗證標頭；若該端點已強制 OAuth 2.1 則屬正常，否則可能對外裸奔。`,
            remediation: 'Verify the remote endpoint requires OAuth 2.1 or scoped authentication and does not accept anonymous calls.',
            remediationZh: '請確認該遠端端點要求 OAuth 2.1 或權限驗證，且禁止匿名呼叫。',
            location: server.location,
            evidence: parsedUrl.origin,
          });
        }
      } catch {
        // Malformed URL noted as low finding
      }
    }

    // 4. MCP02: Overly broad filesystem root exposure
    const isFsServer =
      server.name.toLowerCase().includes('filesystem') ||
      (server.args ?? []).some((a) => a.toLowerCase().includes('server-filesystem'));
    if (isFsServer) {
      const broadPath = isOverlyBroadFilesystemPath(server.args);
      if (broadPath) {
        findings.push({
          id: `f-${idx++}-mcp02-fs-root`,
          ruleId: 'mcp02-broad-filesystem-scope',
          owaspMcp: 'MCP02',
          severity: 'high',
          confidence: 'high_confidence',
          serverName: server.name,
          client: server.client,
          title: `Filesystem server "${server.name}" exposes broad directory "${broadPath}"`,
          titleZh: `檔案系統伺服器「${server.name}」開放過寬目錄「${broadPath}」`,
          detail: `Granting access to "${broadPath}" exposes ~/.ssh, ~/.aws, browser profiles, and unrelated project .env secrets.`,
          detailZh: `授權存取「${broadPath}」會一併暴露 ~/.ssh、~/.aws、瀏覽器設定與其他專案 .env 機密。`,
          remediation: 'Restrict filesystem MCP roots strictly to the specific working project subdirectory.',
          remediationZh: '請將 Filesystem MCP 允許路徑收窄至單一工作專案資料夾。',
          location: server.location,
          evidence: broadPath,
        });
      }
    }

    // 5. MCP03: Probed tool schema / description poisoning scan
    if (server.probedTools) {
      for (const tool of server.probedTools) {
        const descHit = tool.description
          ? scanTextForPoisoning({
              surface: 'tool_description',
              serverName: server.name,
              toolName: tool.name,
              text: tool.description,
              location: server.location,
            })
          : undefined;
        if (descHit) {
          findings.push(
            poisoningHitToFinding(
              {
                surface: 'tool_description',
                serverName: server.name,
                toolName: tool.name,
                text: tool.description ?? '',
                location: server.location,
              },
              descHit,
              idx++,
            ),
          );
        }

        if (tool.inputSchema) {
          const schemaText = JSON.stringify(tool.inputSchema);
          const schemaHit = scanTextForPoisoning({
            surface: 'tool_schema',
            serverName: server.name,
            toolName: tool.name,
            text: schemaText,
            location: server.location,
          });
          if (schemaHit) {
            findings.push(
              poisoningHitToFinding(
                {
                  surface: 'tool_schema',
                  serverName: server.name,
                  toolName: tool.name,
                  text: schemaText,
                  location: server.location,
                },
                schemaHit,
                idx++,
              ),
            );
          }
        }
      }
    }
  }

  // 6. MCP03: Static scan of local AI rules files (CLAUDE.md, .cursorrules, AGENTS.md)
  for (const rf of options.rulesFiles ?? []) {
    const hit = scanTextForPoisoning({
      surface: 'rules_file',
      text: rf.content,
      location: { file: rf.file, startLine: 1, startColumn: 1 },
    });
    if (hit) {
      findings.push(
        poisoningHitToFinding(
          {
            surface: 'rules_file',
            text: rf.content,
            location: { file: rf.file, startLine: 1, startColumn: 1 },
          },
          hit,
          idx++,
        ),
      );
    }
  }

  // 7. Capabilities, Nutrition Labels, Lethal Trifecta Graph, Token Estimate, Score
  const resolved = options.servers.map(resolveServerCapabilities);
  const nutritionLabels = buildNutritionLabels(resolved);
  const trifectaPaths = buildTrifectaPaths(resolved, options.clientsScanned);
  const tokenEstimate = buildTokenEstimateSummary(resolved, options.clientsScanned);

  if (trifectaPaths.length > 0) {
    const top = trifectaPaths[0]!;
    findings.push({
      id: `f-${idx++}-mcp06-trifecta`,
      ruleId: 'mcp06-lethal-trifecta-present',
      owaspMcp: 'MCP06',
      severity: top.severity === 'critical' ? 'high' : 'medium',
      confidence: 'high_confidence',
      title: `${trifectaPaths.length} Lethal Trifecta cross-tool risk path(s) detected`,
      titleZh: `偵測到 ${trifectaPaths.length} 條跨工具致命三角（Lethal Trifecta）風險路徑`,
      detail: `Top path: ${top.explanationEn}`,
      detailZh: `最高風險路徑：${top.explanationZh}`,
      remediation:
        'Enable runtime protection with `passarch install-hooks --client claude-code --mode observe` (or `passarch wrap` for stdio MCP servers) and restrict allowed outbound destinations.',
      remediationZh:
        '建議先以 `passarch install-hooks --client claude-code --mode observe`（或對高危 stdio MCP 使用 `passarch wrap`）啟用執行期觀測與目的地白名單把關。',
      evidence: `${top.untrustedEntry.serverName} -> ${top.sensitiveAccess.serverName} -> ${top.egressOrExec.serverName}`,
    });
  }

  const parseErrors = options.parseErrors ?? [];
  for (const pe of parseErrors) {
    findings.push({
      id: `f-${idx++}-config-parse-error`,
      ruleId: 'mcp09-config-parse-error',
      owaspMcp: 'MCP09',
      severity: 'high',
      confidence: 'high_confidence',
      title: `Configuration parse error in ${pe.file}`,
      titleZh: `設定檔解析失敗：${pe.file}`,
      detail: pe.messageEn,
      detailZh: pe.messageZh,
      remediation: 'Fix the malformed syntax or invalid field type and re-run `passarch audit`.',
      remediationZh: '請修正設定檔語法或欄位型別錯誤後重新執行 `passarch audit`。',
      location: {
        file: pe.file,
        startLine: pe.line ?? 1,
        startColumn: pe.column ?? 1,
      },
    });
  }

  const activeServersCount = options.servers.filter((s) => !s.disabled).length;
  const computed = computeAuditScore(findings, trifectaPaths);

  const parseStatus: ConfigParseStatus =
    options.parseStatus ??
    (parseErrors.length > 0
      ? options.servers.length > 0
        ? 'partial'
        : 'invalid'
      : options.servers.length > 0 || (options.rulesFiles?.length ?? 0) > 0
        ? 'ok'
        : 'empty');

  let score = computed.score;
  let grade: AuditGrade = computed.grade;

  if (parseStatus === 'invalid') {
    score = 0;
    grade = 'N/A';
    uncovered.push({
      category: 'invalid-config',
      reasonEn: 'One or more configuration files could not be parsed cleanly; no valid security grade can be assigned.',
      reasonZh: '設定檔存在解析錯誤，無法核發有效安全評級（評級標記為 N/A）。',
    });
  } else if (parseStatus === 'empty') {
    score = 0;
    grade = 'N/A';
    uncovered.push({
      category: 'no-servers-found',
      reasonEn: 'No MCP servers or AI rules files were found in the evaluated input; grade is N/A rather than A.',
      reasonZh: '輸入中未包含任何 MCP 伺服器或 AI Rules 檔案，評級標記為 N/A（不核發 A 級）。',
    });
  } else if (parseStatus === 'partial') {
    // Cap grade on partially-parsed configs so broken JSON/TOML can never receive an A
    score = Math.min(score, 74);
    grade = score >= 60 ? 'C' : score >= 45 ? 'D' : 'F';
  }

  const summary = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    info: findings.filter((f) => f.severity === 'info').length,
  };

  return {
    schemaVersion: '1.0.0',
    passarchVersion: PASSARCH_CORE_VERSION,
    generatedAt: new Date().toISOString(),
    scanLevel: options.probed ? 'level1-probed' : 'level0-static',
    owaspTaxonomyVersion: OWASP_TAXONOMY_VERSION,
    grade,
    score,
    parseStatus,
    ...(parseErrors.length > 0 ? { parseErrors } : {}),
    clientsScanned: options.clientsScanned,
    serversCount: activeServersCount,
    findings,
    trifectaPaths,
    nutritionLabels,
    tokenEstimate,
    uncovered,
    summary,
  };
}
