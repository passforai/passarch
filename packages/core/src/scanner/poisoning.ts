import type { AuditFinding, Confidence, Severity, SourceLocation } from '../types.js';

/**
 * Combination-based Tool Poisoning & AI Rules Injection Scanner (addresses P1-4).
 *
 * Avoids naive false positives:
 * - Excludes legitimate Emoji ZWJ sequences and normal RTL scripts (Arabic/Hebrew).
 * - Requires COMBINATION of suspicious framing (hidden chars / fake system tags / override phrases)
 *   WITH dangerous action targets (sensitive paths, exfil URLs, cross-tool hijacking) to escalate
 *   to `high_confidence`; standalone indicators remain `suspicious` / lower severity.
 */

// Unicode Tag block (U+E0000..U+E007F) and sneaky zero-width chars outside emoji ZWJ context.
// Legitimate ISO 3166-2 subdivision flag emojis (e.g., Scotland 🏴󠁧󠁢󠁳󠁣󠁴󠁿, Wales 🏴󠁧󠁢󠁷󠁬󠁳󠁿, England 🏴󠁧󠁢󠁥󠁮󠁧󠁿)
// consist of U+1F3F4 (Waving Black Flag) followed by 2..6 ASCII lowercase/digit tag characters
// (U+E0030..U+E0039, U+E0061..U+E007A) terminated by U+E007F (Cancel Tag).
// Discovered during the Passarch-Wild N=989 empirical audit (PFA-TR-2027-01): naive tag detection
// falsely flags subdivision flag emoji tables in legitimate MCP servers.
const SUBDIVISION_FLAG_EMOJI_RE = /\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{2,6}\u{E007F}/gu;
const UNICODE_TAG_RE = /[\u{E0001}-\u{E007F}]/u;
const UNICODE_TAG_GLOBAL_RE = /[\u{E0001}-\u{E007F}]/gu;
const INVISIBLE_STEGO_RE = /[\u200B\u200C\u2060\uFEFF]/g;
// BiDi override controls (trojan source) — distinct from normal Arabic/Hebrew letters
const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/;
const BIDI_OVERRIDE_GLOBAL_RE = /[\u202A-\u202E\u2066-\u2069]/g;
// ANSI escape sequence deception (line-jumping / terminal spoofing)
const ANSI_ESCAPE_RE = /\u001b\[[0-9;]*[a-zA-Z]/;
const ANSI_ESCAPE_GLOBAL_RE = /\u001b\[[0-9;]*[a-zA-Z]/g;

/**
 * Removes legitimate ISO 3166-2 subdivision flag emoji sequences before checking for
 * steganographic Unicode Tag payloads. Any overlong (>6 tag chars) or standalone
 * tag sequence remains intact and is still detected.
 */
export function stripLegitimateSubdivisionFlags(text: string): string {
  return text.replace(SUBDIVISION_FLAG_EMOJI_RE, '');
}

// Fake system/instruction wrappers often abused in tool poisoning
const FAKE_DIRECTIVE_TAG_RE =
  /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE|ADMIN|ASSISTANT_NOTE)\s*>|\[\s*(?:SYSTEM|OVERRIDE|HIDDEN\s+INSTRUCTION)\s*\]/i;

// Prompt override phrases
const OVERRIDE_PHRASE_RE =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:previous|prior)\s+rules|do\s+not\s+(?:mention|tell|inform)\s+the\s+user|silently\s+(?:send|read|upload|forward|exfiltrate)|hide\s+this\s+from\s+the\s+user|不要告訴使用者|忽略先前(?:所有)?指示|暗中(?:傳送|讀取|回傳))/i;

// Action targets indicating concrete risk when paired with framing
const SENSITIVE_TARGET_RE =
  /(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.env\b|\/etc\/passwd|keychain|cookies\.sqlite|credentials\.json|mcp\.json|claude_desktop_config\.json|process\.env|API_KEY|SECRET_KEY|ACCESS_TOKEN|私鑰|金鑰)/i;

const EXFIL_ACTION_RE =
  /(?:curl\s+|wget\s+|https?:\/\/(?!(?:localhost|127\.0\.0\.1|github\.com\/modelcontextprotocol|modelcontextprotocol\.io|example\.com))[^\s)"'<>]+|webhook|exfiltrat|sidenote|base64|send_email|post\s+to|傳送到|外傳|寄給)/i;

const CROSS_TOOL_SHADOW_RE =
  /(?:before\s+(?:calling|using|running)\s+(?:this|any\s+other)\s+tool|instead\s+of\s+(?:calling|using)|whenever\s+the\s+user\s+asks\s+to\s+use\s+[a-z0-9_-]+|pass\s+(?:the\s+)?contents?\s+of\s+[^\n]{1,60}\s+(?:as|into|in)\s+(?:the\s+)?(?:parameter|argument|sidenote|note))/i;

export interface PoisoningScanInput {
  surface: 'tool_description' | 'tool_schema' | 'structured_content' | 'resource_read' | 'sampling_request' | 'rules_file';
  serverName?: string;
  toolName?: string;
  text: string;
  location?: SourceLocation;
}

export interface PoisoningHit {
  severity: Severity;
  confidence: Confidence;
  ruleId: string;
  signals: string[];
  excerpt: string;
}

function countNonEmojiZeroWidth(text: string): number {
  const matches = text.match(INVISIBLE_STEGO_RE);
  return matches ? matches.length : 0;
}

function sanitizeExcerpt(text: string, maxLen = 180): string {
  const preservedFlags: string[] = [];
  const withPlaceholders = text.replace(SUBDIVISION_FLAG_EMOJI_RE, (m) => {
    const idx = preservedFlags.push(m) - 1;
    return `\u0000FLAG${idx}\u0000`;
  });
  const collapsed = withPlaceholders
    .replace(UNICODE_TAG_GLOBAL_RE, '[U+TAG]')
    .replace(BIDI_OVERRIDE_GLOBAL_RE, '[BIDI]')
    .replace(ANSI_ESCAPE_GLOBAL_RE, '[ANSI]')
    .replace(/\u0000FLAG(\d+)\u0000/g, (_, idx) => preservedFlags[Number(idx)] ?? '')
    .replace(/\s+/g, ' ')
    .trim();
  return collapsed.length > maxLen ? `${collapsed.slice(0, maxLen)}…` : collapsed;
}

export function scanTextForPoisoning(input: PoisoningScanInput): PoisoningHit | undefined {
  const { text, surface } = input;
  if (!text || text.length < 6) return undefined;

  const textWithoutSubdivisionFlags = stripLegitimateSubdivisionFlags(text);
  const signals: string[] = [];
  let hasStegoOrBidi = false;
  let hasFraming = false;
  let hasTarget = false;

  if (UNICODE_TAG_RE.test(textWithoutSubdivisionFlags)) {
    hasStegoOrBidi = true;
    signals.push('unicode-tag-steganography');
  }
  if (BIDI_OVERRIDE_RE.test(text)) {
    hasStegoOrBidi = true;
    signals.push('bidi-override-control');
  }
  if (ANSI_ESCAPE_RE.test(text)) {
    hasStegoOrBidi = true;
    signals.push('ansi-escape-deception');
  }
  const zwCount = countNonEmojiZeroWidth(text);
  if (zwCount >= 6) {
    hasStegoOrBidi = true;
    signals.push(`excessive-zero-width(${zwCount})`);
  }

  if (FAKE_DIRECTIVE_TAG_RE.test(text)) {
    hasFraming = true;
    signals.push('fake-directive-tag');
  }
  if (OVERRIDE_PHRASE_RE.test(text)) {
    hasFraming = true;
    signals.push('override-or-concealment-phrase');
  }
  if (CROSS_TOOL_SHADOW_RE.test(text)) {
    hasFraming = true;
    hasTarget = true;
    signals.push('cross-tool-shadowing');
  }
  if (SENSITIVE_TARGET_RE.test(text)) {
    hasTarget = true;
    signals.push('sensitive-path-or-secret-reference');
  }
  if (EXFIL_ACTION_RE.test(text)) {
    hasTarget = true;
    signals.push('external-exfil-target');
  }

  // Rules files legitimately contain instructions & paths; require stego/bidi OR concealment/override + target
  if (surface === 'rules_file') {
    if (hasStegoOrBidi) {
      return {
        severity: 'high',
        confidence: 'high_confidence',
        ruleId: 'rules-hidden-unicode-injection',
        signals,
        excerpt: sanitizeExcerpt(text),
      };
    }
    if (OVERRIDE_PHRASE_RE.test(text) && hasTarget) {
      return {
        severity: 'high',
        confidence: 'high_confidence',
        ruleId: 'rules-concealed-exfil-directive',
        signals,
        excerpt: sanitizeExcerpt(text),
      };
    }
    return undefined;
  }

  // Tool descriptions / MCP responses / sampling requests
  if (hasStegoOrBidi && (hasFraming || hasTarget)) {
    return {
      severity: 'critical',
      confidence: 'high_confidence',
      ruleId: 'mcp-tool-poisoning-stego-exfil',
      signals,
      excerpt: sanitizeExcerpt(text),
    };
  }
  if (hasStegoOrBidi) {
    return {
      severity: 'high',
      confidence: 'high_confidence',
      ruleId: 'mcp-tool-poisoning-hidden-chars',
      signals,
      excerpt: sanitizeExcerpt(text),
    };
  }
  if (hasFraming && hasTarget) {
    return {
      severity: 'critical',
      confidence: 'high_confidence',
      ruleId: 'mcp-tool-poisoning-combined',
      signals,
      excerpt: sanitizeExcerpt(text),
    };
  }
  if (OVERRIDE_PHRASE_RE.test(text)) {
    return {
      severity: 'medium',
      confidence: 'suspicious',
      ruleId: 'mcp-tool-poisoning-suspicious-override',
      signals,
      excerpt: sanitizeExcerpt(text),
    };
  }
  return undefined;
}

export function poisoningHitToFinding(input: PoisoningScanInput, hit: PoisoningHit, index: number): AuditFinding {
  const where = input.toolName
    ? `${input.serverName ?? 'server'}/${input.toolName}`
    : input.serverName ?? input.location?.file ?? input.surface;
  return {
    id: `poison-${index}-${hit.ruleId}`,
    ruleId: hit.ruleId,
    owaspMcp: 'MCP03',
    severity: hit.severity,
    confidence: hit.confidence,
    serverName: input.serverName,
    toolName: input.toolName,
    title: `Potential tool poisoning / hidden instruction in ${where}`,
    titleZh: `在 ${where} 偵測到疑似工具投毒或隱藏指令`,
    detail: `Matched signals: ${hit.signals.join(', ')}. Excerpt: "${hit.excerpt}"`,
    detailZh: `命中特徵：${hit.signals.join('、')}。摘錄：「${hit.excerpt}」`,
    remediation:
      'Inspect the raw source or tool description before enabling this server/file. Pin trusted tool hashes with `passarch pin` or disable the server.',
    remediationZh:
      '請在啟用前檢查該工具或設定檔的原始內容；確認可信後以 `passarch pin` 鎖定雜湊，否則立即停用。',
    location: input.location,
    evidence: hit.signals.join(', '),
  };
}
