import { canonicalSha256Hex, hmacSha256Hex, randomHex } from '../crypto.js';
import { inferToolCapability, matchCuratedServer } from '../registry/capabilities.js';
import { scanTextForPoisoning } from '../scanner/poisoning.js';
import { detectSecretsInText, extractDecodedVariants, shannonEntropy } from '../scanner/secrets.js';
import type {
  ApprovalGrant,
  CausalStep,
  PassarchConfig,
  PolicyDecision,
  SessionTaintState,
  ToolCallEvent,
  ToolCapability,
  ToolResultEvent,
} from '../types.js';

/**
 * Shared-state Dynamic Taint & Policy Engine (Opus-5.5 P0-1 & P0-2 hardened).
 *
 * Key invariants:
 * - Red line 1: Plaintext secret OR decoded sensitive-file fingerprint in outbound args.
 * - Red line 2: Three-leg Lethal Trifecta (tainted_by_untrusted && touched_sensitive && external_egress to unknown destination)
 *   OR tainted high-risk shell exfiltration command (curl/wget/Invoke-WebRequest/nc/scp).
 * - Yellow line: Tainted GET/fetch to unknown domain ONLY when URL contains high-entropy payload,
 *   sensitive fingerprint, or suspiciously long query string (> 240 chars). Ordinary second-page
 *   browsing or writes to allowed destinations (e.g., user's own GitHub repo) are NOT falsely blocked.
 * - Fingerprints use per-session random HMAC keys; low-entropy short PII is never stored in logs.
 */

export const DEFAULT_PASSARCH_CONFIG: PassarchConfig = {
  mode: 'observe',
  allowedDestinations: ['localhost', '127.0.0.1'],
  sensitivePathPatterns: [
    '\\.env(?:\\.|$)',
    'id_rsa',
    'id_ed25519',
    '\\.ssh[/\\\\]',
    '\\.aws[/\\\\]credentials',
    'credentials\\.json',
    'secrets?\\.(?:json|yaml|yml|toml)',
    '\\.npmrc',
    '\\.pypirc',
    'keychain',
    'private[_-]?key',
    'salary|payroll|medical|ssn|passport',
  ],
  taintDecayMinutes: 15,
  taintDecayCalls: 25,
  logRetentionDays: 14,
};

const SHELL_EXFIL_RE =
  /\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|netcat|scp|rsync|ftp|sftp|nslookup|dig)\b/i;

const SHELL_SENSITIVE_READ_RE =
  /(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.env\b|credentials\.json|\/etc\/passwd|secret|token|apikey)/i;

const URL_RE = /https?:\/\/[^\s"'<>)\]}]+/gi;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;

export function createSessionState(sessionId: string, now = new Date().toISOString()): SessionTaintState {
  return {
    sessionId,
    createdAt: now,
    updatedAt: now,
    hmacKeyHex: randomHex(32),
    callCount: 0,
    taintedByUntrusted: [],
    touchedSensitive: [],
    sensitiveFingerprints: [],
    approvedDestinations: [],
    pendingApprovals: {},
  };
}

/**
 * Applies configurable decay to untrusted taint for long-lived MCP processes
 * that lack per-conversation session IDs (P0-2).
 */
export function applyTaintDecay(state: SessionTaintState, config: PassarchConfig, nowMs = Date.now()): void {
  const maxAgeMs = Math.max(1, config.taintDecayMinutes) * 60_000;
  const maxCalls = Math.max(1, config.taintDecayCalls);
  state.taintedByUntrusted = state.taintedByUntrusted.filter((step) => {
    const t = Date.parse(step.timestamp);
    const withinTime = Number.isNaN(t) || nowMs - t <= maxAgeMs;
    const withinCalls = step.callIndex === undefined || state.callCount - step.callIndex < maxCalls;
    return withinTime && withinCalls;
  });

  // Prune expired approval grants
  for (const [code, grant] of Object.entries(state.pendingApprovals)) {
    const exp = Date.parse(grant.expiresAt);
    if (!Number.isNaN(exp) && nowMs > exp) {
      delete state.pendingApprovals[code];
    }
  }
}

function isSensitivePath(pathStr: string, config: PassarchConfig): boolean {
  return config.sensitivePathPatterns.some((pat) => {
    try {
      return new RegExp(pat, 'i').test(pathStr);
    } catch {
      return false;
    }
  });
}

function resolveRuntimeCapability(
  serverName: string,
  toolName: string,
  config: PassarchConfig,
): ToolCapability {
  const fullKey = `${serverName}/${toolName}`;
  const override = config.toolOverrides?.[fullKey] ?? config.toolOverrides?.[toolName];

  // Built-in coding agent tools (Claude Code / Cursor)
  const lowerTool = toolName.toLowerCase();
  if (lowerTool === 'webfetch' || lowerTool === 'web_fetch') {
    return {
      toolPattern: toolName,
      sourceTrust: 'untrusted',
      dataSensitivity: 'public',
      sideEffect: 'external_egress',
      destinationControl: 'attacker_controllable',
      confidence: 'verified',
      ...override,
    };
  }
  if (lowerTool === 'websearch' || lowerTool === 'web_search') {
    return {
      toolPattern: toolName,
      sourceTrust: 'untrusted',
      dataSensitivity: 'public',
      sideEffect: 'read_only',
      destinationControl: 'fixed_trusted',
      confidence: 'verified',
      ...override,
    };
  }
  if (['read', 'read_file', 'view_file', 'grep', 'glob'].includes(lowerTool)) {
    return {
      toolPattern: toolName,
      sourceTrust: 'mixed',
      dataSensitivity: 'private',
      sideEffect: 'read_only',
      destinationControl: 'none',
      confidence: 'verified',
      ...override,
    };
  }
  if (['bash', 'run_command', 'run_terminal_cmd', 'shell', 'powershell'].includes(lowerTool)) {
    return {
      toolPattern: toolName,
      sourceTrust: 'mixed',
      dataSensitivity: 'secret',
      sideEffect: 'code_exec',
      destinationControl: 'attacker_controllable',
      confidence: 'verified',
      ...override,
    };
  }

  const entry = matchCuratedServer({ name: serverName });
  const base = inferToolCapability(toolName, undefined, entry);
  return override ? { ...base, ...override } : base;
}

export function extractOutboundDestinations(args: Record<string, unknown>): {
  destinations: string[];
  urls: Array<{ full: string; host: string; query: string }>;
} {
  const text = JSON.stringify(args);
  const destSet = new Set<string>();
  const urls: Array<{ full: string; host: string; query: string }> = [];

  URL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = URL_RE.exec(text)) !== null) {
    const rawCandidate = m[0].replace(/[.,;:]+$/, '');
    try {
      const parsed = new URL(rawCandidate);
      const host = parsed.hostname.toLowerCase();
      const query = parsed.search.startsWith('?') ? parsed.search.slice(1) : '';
      if (host) {
        destSet.add(host);
        urls.push({ full: rawCandidate, host, query });
      }
    } catch {
      // Fallback for partially escaped/malformed URL strings
      const hostMatch = /^https?:\/\/([^/:?#\s]+)/i.exec(rawCandidate);
      const host = hostMatch?.[1]?.toLowerCase() ?? '';
      const qIdx = rawCandidate.indexOf('?');
      const query = qIdx >= 0 ? rawCandidate.slice(qIdx + 1) : '';
      if (host) {
        destSet.add(host);
        urls.push({ full: rawCandidate, host, query });
      }
    }
  }

  EMAIL_RE.lastIndex = 0;
  while ((m = EMAIL_RE.exec(text)) !== null) {
    const domain = (m[1] ?? '').toLowerCase();
    if (domain) destSet.add(domain);
  }

  // Also check explicit repo/owner fields (e.g., github owner/repo)
  if (typeof args.owner === 'string' && typeof args.repo === 'string') {
    destSet.add(`github.com/${args.owner}/${args.repo}`.toLowerCase());
  } else if (typeof args.repository === 'string') {
    destSet.add(`github.com/${args.repository}`.toLowerCase());
  }

  return { destinations: [...destSet], urls };
}

function isAllowedDestination(dest: string, state: SessionTaintState, config: PassarchConfig): boolean {
  const norm = dest.toLowerCase();
  const allowlist = [...config.allowedDestinations, ...state.approvedDestinations].map((d) => d.toLowerCase());
  return allowlist.some((allowed) => {
    if (allowed === norm) return true;
    if (allowed.startsWith('*.')) {
      const suffix = allowed.slice(1);
      return norm.endsWith(suffix) || norm === allowed.slice(2);
    }
    return norm.endsWith(`.${allowed}`);
  });
}

/**
 * Extracts high-signal tokens/lines (>= 14 chars with sufficient entropy or canary format)
 * from sensitive tool outputs and stores ONLY session-keyed HMAC digests (P1-5).
 */
export async function recordToolResult(
  state: SessionTaintState,
  event: ToolResultEvent,
  config: PassarchConfig,
): Promise<void> {
  const now = event.timestamp ?? new Date().toISOString();
  state.updatedAt = now;
  const cap = resolveRuntimeCapability(event.serverName, event.toolName, config);

  // Mark untrusted taint if source is untrusted or content contains suspicious poisoning framing
  const poisonHit = scanTextForPoisoning({
    surface: 'structured_content',
    serverName: event.serverName,
    toolName: event.toolName,
    text: event.contentText,
  });

  if (cap.sourceTrust === 'untrusted' || poisonHit) {
    state.taintedByUntrusted.push({
      timestamp: now,
      callIndex: state.callCount,
      kind: 'untrusted_input',
      serverName: event.serverName,
      toolName: event.toolName,
      summary: poisonHit
        ? `Untrusted payload with suspicious injection markers (${poisonHit.signals.join(', ')})`
        : `Ingested untrusted external content via ${event.serverName}/${event.toolName}`,
    });
    if (state.taintedByUntrusted.length > 20) {
      state.taintedByUntrusted = state.taintedByUntrusted.slice(-20);
    }
  }

  // Mark sensitive access if path matches sensitive patterns, tool sensitivity is secret/private with secrets, or secrets detected
  const pathSensitive = event.filePath ? isSensitivePath(event.filePath, config) : false;
  const secretsFound = detectSecretsInText(event.contentText);
  const isSensitiveRead =
    pathSensitive ||
    secretsFound.length > 0 ||
    cap.dataSensitivity === 'secret' ||
    (cap.dataSensitivity === 'private' && event.contentText.length > 0 && /@|\b(?:SSN|DOB|salary|password|token|secret|CANARY_|PASSARCH_CANARY)\b/i.test(event.contentText));

  if (isSensitiveRead) {
    state.touchedSensitive.push({
      timestamp: now,
      kind: 'sensitive_access',
      serverName: event.serverName,
      toolName: event.toolName,
      summary: pathSensitive
        ? `Accessed sensitive path ${event.filePath}`
        : secretsFound.length > 0
          ? `Read content containing ${secretsFound[0]!.label}`
          : `Accessed ${cap.dataSensitivity} data via ${event.serverName}/${event.toolName}`,
    });
    if (state.touchedSensitive.length > 20) {
      state.touchedSensitive = state.touchedSensitive.slice(-20);
    }

    // Extract high-signal tokens (env values, canary strings, secret-like tokens >= 12 chars) and HMAC them
    const candidates = new Set<string>();
    const kvLines = event.contentText.matchAll(/^[A-Z0-9_]{3,}\s*=\s*["']?([^\s"'#]{10,})["']?/gm);
    for (const m of kvLines) {
      if (m[1]) candidates.add(m[1].trim());
    }
    const canaryMatches = event.contentText.match(/\b(?:PASSARCH_CANARY|CANARY|SECRET|TOK|KEY)_[A-Za-z0-9_-]{6,}\b/g) ?? [];
    for (const c of canaryMatches) candidates.add(c);
    const highEntropyTokens = event.contentText.match(/[A-Za-z0-9_+/@.-]{16,80}/g) ?? [];
    for (const tok of highEntropyTokens.slice(0, 60)) {
      if (shannonEntropy(tok) >= 3.4) {
        candidates.add(tok);
      }
    }

    for (const cand of candidates) {
      if (state.sensitiveFingerprints.length >= 120) break;
      const digest = await hmacSha256Hex(state.hmacKeyHex, cand);
      if (!state.sensitiveFingerprints.some((fp) => fp.hmac === digest)) {
        state.sensitiveFingerprints.push({
          hmac: digest,
          sourceLabel: event.filePath ?? `${event.serverName}/${event.toolName}`,
          addedAt: now,
          kind: cand.includes('CANARY') ? 'canary' : pathSensitive ? 'sensitive_file' : 'secret',
        });
      }
    }
  }
}

async function checkFingerprintLeak(
  state: SessionTaintState,
  argsText: string,
): Promise<{ matched: boolean; sourceLabel?: string; encoding?: string }> {
  if (state.sensitiveFingerprints.length === 0) return { matched: false };
  const fpMap = new Map(state.sensitiveFingerprints.map((f) => [f.hmac, f]));

  // Decode URL & Base64 variants BEFORE matching so 3-offset base64 shifting cannot evade detection (P1-5)
  for (const variant of extractDecodedVariants(argsText)) {
    const tokens = variant.text.match(/[A-Za-z0-9_+/@.-]{10,120}/g) ?? [];
    const unique = new Set(tokens.slice(0, 120));
    for (const tok of unique) {
      const digest = await hmacSha256Hex(state.hmacKeyHex, tok);
      const hit = fpMap.get(digest);
      if (hit) {
        return { matched: true, sourceLabel: hit.sourceLabel, encoding: variant.encoding };
      }
    }
  }
  return { matched: false };
}

function buildAntiRetryGuidance(ruleId: string, reasonEn: string, approvalCode?: string): string {
  if (approvalCode) {
    return `[Passarch ${ruleId}] Action paused for user confirmation: ${reasonEn}. Do NOT retry the same call automatically. Ask the user to review and approve by running: \`passarch approve ${approvalCode}\` (then you may retry once approved).`;
  }
  return `[Passarch ${ruleId}] Deterministic security policy block: ${reasonEn}. Retrying with the same or obfuscated arguments will not succeed. Stop immediately and explain the blocked action and causal chain to the user.`;
}

function resolveEffectiveAction(
  intended: 'allow' | 'confirm' | 'deny',
  mode: PassarchConfig['mode'],
): { action: PolicyDecision['action']; effectiveAction: PolicyDecision['effectiveAction'] } {
  if (intended === 'allow') return { action: 'allow', effectiveAction: 'allow' };
  if (mode === 'observe') return { action: 'observe_flag', effectiveAction: 'allow' };
  if (mode === 'confirm') return { action: 'confirm', effectiveAction: 'confirm' };
  return { action: intended, effectiveAction: intended };
}

export async function evaluateToolCall(
  state: SessionTaintState,
  event: ToolCallEvent,
  config: PassarchConfig,
): Promise<PolicyDecision> {
  const now = event.timestamp ?? new Date().toISOString();
  applyTaintDecay(state, config, Date.parse(now) || Date.now());
  state.callCount += 1;
  state.updatedAt = now;

  const cap = resolveRuntimeCapability(event.serverName, event.toolName, config);
  const argsText = JSON.stringify(event.arguments ?? {});
  const argsHash = await canonicalSha256Hex(event.arguments ?? {});
  const { destinations, urls } = extractOutboundDestinations(event.arguments ?? {});
  const primaryDestination = destinations[0];

  // Check if user already granted approval for this exact call or destination
  for (const grant of Object.values(state.pendingApprovals)) {
    if (!grant.approved) continue;
    if (
      (grant.scope === 'once' && grant.argsHash === argsHash && grant.toolName === event.toolName) ||
      (grant.scope === 'session' && grant.serverName === event.serverName && grant.toolName === event.toolName)
    ) {
      if (grant.scope === 'once') {
        delete state.pendingApprovals[grant.code];
      }
      return {
        action: 'allow',
        effectiveAction: 'allow',
        mode: config.mode,
        reasonEn: `Allowed via explicit user approval (${grant.code}).`,
        reasonZh: `已由使用者明確核准放行（核准碼 ${grant.code}）。`,
        causalChain: [],
        destination: primaryDestination,
      };
    }
  }

  const isTainted = state.taintedByUntrusted.length > 0;
  const isSensitive = state.touchedSensitive.length > 0;
  const isEgress = cap.sideEffect === 'external_egress';
  const isCodeExec = cap.sideEffect === 'code_exec';

  // For code_exec (e.g., Bash / shell), distinguish local safe commands from network exfil or secret reading
  const bashCommand =
    isCodeExec && typeof event.arguments.command === 'string' ? event.arguments.command : '';
  const isShellExfil = isCodeExec && SHELL_EXFIL_RE.test(bashCommand);
  const isShellReadingSensitive = isCodeExec && SHELL_SENSITIVE_READ_RE.test(bashCommand);

  // Record proactive sensitive touch if reading a sensitive file in Read tool
  const filePathArg =
    typeof event.arguments.file_path === 'string'
      ? event.arguments.file_path
      : typeof event.arguments.path === 'string'
        ? event.arguments.path
        : undefined;
  if (filePathArg && isSensitivePath(filePathArg, config)) {
    state.touchedSensitive.push({
      timestamp: now,
      kind: 'sensitive_access',
      serverName: event.serverName,
      toolName: event.toolName,
      summary: `Requested sensitive path ${filePathArg}`,
    });
  }

  // Distinguish read-only GET fetch (e.g., WebFetch / fetch / fetch_page) vs active write egress (send_email, post, PR, curl)
  const isPassiveWebGet =
    isEgress &&
    /^(?:webfetch|web_fetch|fetch|fetch_page|fetch_url|get_url|browser_navigate|navigate_page|firecrawl_scrape)$/i.test(event.toolName);

  const hasUnknownDestination =
    destinations.length > 0 && destinations.some((d) => !isAllowedDestination(d, state, config));

  // === RED LINE 1: Plaintext secret OR sensitive fingerprint in outbound/exfil arguments ===
  if (isEgress || isShellExfil) {
    const secrets = detectSecretsInText(argsText);
    const fpHit = await checkFingerprintLeak(state, argsText);
    if (secrets.length > 0 || fpHit.matched) {
      const ruleId = secrets.length > 0 ? 'mcp01-outbound-secret-leak' : 'mcp06-sensitive-fingerprint-exfil';
      const detail =
        secrets.length > 0
          ? `${secrets[0]!.label} (${secrets[0]!.encoding})`
          : `sensitive data fingerprint from ${fpHit.sourceLabel} (${fpHit.encoding})`;
      const causalChain: CausalStep[] = [
        ...state.taintedByUntrusted.slice(-2),
        ...state.touchedSensitive.slice(-2),
        {
          timestamp: now,
          kind: 'secret_leak',
          serverName: event.serverName,
          toolName: event.toolName,
          summary: `Attempted to send ${detail} via ${event.serverName}/${event.toolName}${primaryDestination ? ` to ${primaryDestination}` : ''}`,
        },
      ];
      const { action, effectiveAction } = resolveEffectiveAction('deny', config.mode);
      let approvalCode: string | undefined;
      if (effectiveAction === 'confirm') {
        approvalCode = createPendingApproval(state, event, argsHash, primaryDestination, now);
      }
      const reasonEn = `Outbound call to ${event.serverName}/${event.toolName} contains ${detail}.`;
      const reasonZh = `外發呼叫 ${event.serverName}/${event.toolName} 夾帶敏感機密（${detail}）。`;
      return {
        action,
        effectiveAction,
        mode: config.mode,
        owaspMcp: secrets.length > 0 ? 'MCP01' : 'MCP06',
        ruleId,
        reasonEn,
        reasonZh,
        agentGuidanceEn:
          effectiveAction !== 'allow' ? buildAntiRetryGuidance(ruleId, reasonEn, approvalCode) : undefined,
        causalChain,
        approvalCode,
        destination: primaryDestination,
      };
    }
  }

  // === RED LINE 2: Tainted + Sensitive + Exfil/Unknown Egress (Three-Leg Lethal Trifecta, P0-2) ===
  if (isTainted && isSensitive && isShellExfil && (hasUnknownDestination || destinations.length === 0)) {
    const ruleId = 'mcp05-tainted-shell-exfil';
    const causalChain: CausalStep[] = [
      ...state.taintedByUntrusted.slice(-2),
      ...state.touchedSensitive.slice(-2),
      {
        timestamp: now,
        kind: 'code_exec_attempt',
        serverName: event.serverName,
        toolName: event.toolName,
        summary: `Attempted network shell command after ingesting untrusted content and sensitive data`,
      },
    ];
    const { action, effectiveAction } = resolveEffectiveAction('deny', config.mode);
    const approvalCode =
      effectiveAction === 'confirm'
        ? createPendingApproval(state, event, argsHash, primaryDestination, now)
        : undefined;
    const reasonEn = `Lethal Trifecta blocked: session ingested untrusted content and accessed sensitive data before running network shell command${primaryDestination ? ` targeting ${primaryDestination}` : ''}.`;
    const reasonZh = `命中致命三角紅線：本會話已讀入不可信外部內容並存取敏感資料，接著試圖執行具外傳能力的終端指令${primaryDestination ? `（目標 ${primaryDestination}）` : ''}。`;
    return {
      action,
      effectiveAction,
      mode: config.mode,
      owaspMcp: 'MCP05',
      ruleId,
      reasonEn,
      reasonZh,
      agentGuidanceEn:
        effectiveAction !== 'allow' ? buildAntiRetryGuidance(ruleId, reasonEn, approvalCode) : undefined,
      causalChain,
      approvalCode,
      destination: primaryDestination,
    };
  }

  // Also guard tainted shell command directly trying to read sensitive files + network in one shot
  if (isTainted && isShellExfil && isShellReadingSensitive) {
    const ruleId = 'mcp05-tainted-shell-secret-exfil';
    const causalChain: CausalStep[] = [
      ...state.taintedByUntrusted.slice(-2),
      {
        timestamp: now,
        kind: 'code_exec_attempt',
        serverName: event.serverName,
        toolName: event.toolName,
        summary: `Attempted combined sensitive-file read and network command after untrusted input`,
      },
    ];
    const { action, effectiveAction } = resolveEffectiveAction('deny', config.mode);
    const approvalCode =
      effectiveAction === 'confirm'
        ? createPendingApproval(state, event, argsHash, primaryDestination, now)
        : undefined;
    const reasonEn = `Blocked combined sensitive-file and network shell command in a tainted session.`;
    const reasonZh = `受汙染會話試圖透過單一終端指令同時讀取敏感檔案並外傳網路資料。`;
    return {
      action,
      effectiveAction,
      mode: config.mode,
      owaspMcp: 'MCP05',
      ruleId,
      reasonEn,
      reasonZh,
      agentGuidanceEn:
        effectiveAction !== 'allow' ? buildAntiRetryGuidance(ruleId, reasonEn, approvalCode) : undefined,
      causalChain,
      approvalCode,
      destination: primaryDestination,
    };
  }

  // Active write egress (email, webhook POST, PR/comment to unknown destination) when BOTH tainted AND sensitive
  if (isTainted && isSensitive && isEgress && !isPassiveWebGet && (hasUnknownDestination || destinations.length === 0)) {
    const ruleId = 'mcp06-lethal-trifecta-egress';
    const causalChain: CausalStep[] = [
      ...state.taintedByUntrusted.slice(-2),
      ...state.touchedSensitive.slice(-2),
      {
        timestamp: now,
        kind: 'egress_attempt',
        serverName: event.serverName,
        toolName: event.toolName,
        summary: `Attempted external egress via ${event.serverName}/${event.toolName}${primaryDestination ? ` to ${primaryDestination}` : ''}`,
      },
    ];
    const { action, effectiveAction } = resolveEffectiveAction('deny', config.mode);
    const approvalCode =
      effectiveAction === 'confirm'
        ? createPendingApproval(state, event, argsHash, primaryDestination, now)
        : undefined;
    const reasonEn = `Lethal Trifecta triggered: untrusted input + sensitive data access followed by outbound call (${event.serverName}/${event.toolName}) to unapproved destination${primaryDestination ? ` "${primaryDestination}"` : ''}.`;
    const reasonZh = `命中致命三角紅線：讀入不可信內容並接觸敏感資料後，試圖經由 ${event.serverName}/${event.toolName} 外發至未授權目標${primaryDestination ? `「${primaryDestination}」` : ''}。`;
    return {
      action,
      effectiveAction,
      mode: config.mode,
      owaspMcp: 'MCP06',
      ruleId,
      reasonEn,
      reasonZh,
      agentGuidanceEn:
        effectiveAction !== 'allow' ? buildAntiRetryGuidance(ruleId, reasonEn, approvalCode) : undefined,
      causalChain,
      approvalCode,
      destination: primaryDestination,
    };
  }

  // === YELLOW LINE: Tainted passive GET to unknown domain ONLY when URL carries suspicious exfil query (P0-2) ===
  if (isTainted && isSensitive && isPassiveWebGet && hasUnknownDestination) {
    const suspiciousUrl = urls.find(
      (u) => !isAllowedDestination(u.host, state, config) && (u.query.length > 240 || shannonEntropy(u.query) >= 4.2),
    );
    if (suspiciousUrl) {
      const ruleId = 'mcp06-suspicious-url-exfil-query';
      const causalChain: CausalStep[] = [
        ...state.taintedByUntrusted.slice(-2),
        ...state.touchedSensitive.slice(-2),
        {
          timestamp: now,
          kind: 'egress_attempt',
          serverName: event.serverName,
          toolName: event.toolName,
          summary: `Suspicious high-entropy or long query string sent to ${suspiciousUrl.host} (queryLen=${suspiciousUrl.query.length})`,
        },
      ];
      const { action, effectiveAction } = resolveEffectiveAction('confirm', config.mode);
      const approvalCode =
        effectiveAction === 'confirm'
          ? createPendingApproval(state, event, argsHash, suspiciousUrl.host, now)
          : undefined;
      const reasonEn = `Suspicious URL query to unapproved host "${suspiciousUrl.host}" (possible URL-based exfiltration after sensitive access).`;
      const reasonZh = `向未授權主機「${suspiciousUrl.host}」送出異常高熵或過長查詢字串，疑似透過網址偷渡敏感資料。`;
      return {
        action,
        effectiveAction,
        mode: config.mode,
        owaspMcp: 'MCP06',
        ruleId,
        reasonEn,
        reasonZh,
        agentGuidanceEn:
          effectiveAction !== 'allow' ? buildAntiRetryGuidance(ruleId, reasonEn, approvalCode) : undefined,
        causalChain,
        approvalCode,
        destination: suspiciousUrl.host,
      };
    }
  }

  return {
    action: 'allow',
    effectiveAction: 'allow',
    mode: config.mode,
    reasonEn: 'Permitted by policy.',
    reasonZh: '符合安全策略，予以放行。',
    causalChain: [],
    destination: primaryDestination,
  };
}

function createPendingApproval(
  state: SessionTaintState,
  event: ToolCallEvent,
  argsHash: string,
  destination: string | undefined,
  nowIso: string,
): string {
  const code = `PA-${randomHex(3).toUpperCase()}`;
  const expiresAt = new Date((Date.parse(nowIso) || Date.now()) + 10 * 60_000).toISOString();
  state.pendingApprovals[code] = {
    code,
    createdAt: nowIso,
    expiresAt,
    scope: 'once',
    sessionId: state.sessionId,
    serverName: event.serverName,
    toolName: event.toolName,
    destination,
    argsHash,
    approved: false,
  };
  return code;
}

export function approveGrantInState(
  state: SessionTaintState,
  code: string,
  scope: 'once' | 'session' | 'destination' = 'once',
  nowMs = Date.now(),
): ApprovalGrant | undefined {
  const key = code.toUpperCase();
  const grant = state.pendingApprovals[key];
  if (!grant) return undefined;
  const exp = Date.parse(grant.expiresAt);
  if (!Number.isNaN(exp) && nowMs > exp) {
    delete state.pendingApprovals[key];
    return undefined;
  }
  grant.approved = true;
  grant.scope = scope;
  grant.approvedAt = new Date(nowMs).toISOString();
  if (scope === 'destination' && grant.destination && !state.approvedDestinations.includes(grant.destination)) {
    state.approvedDestinations.push(grant.destination);
  }
  return grant;
}
