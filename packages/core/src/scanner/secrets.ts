/**
 * Secret & Credential Detector + Base64/URL Decoding + Safe Redaction.
 * Pure JS (browser & Node compatible).
 */

export interface SecretMatch {
  ruleId: string;
  label: string;
  encoding: 'plain' | 'url_decoded' | 'base64_decoded';
  redactedPreview: string;
}

interface SecretPattern {
  ruleId: string;
  label: string;
  regex: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { ruleId: 'secret-openai-key', label: 'OpenAI API Key', regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g },
  { ruleId: 'secret-anthropic-key', label: 'Anthropic API Key', regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g },
  { ruleId: 'secret-github-token', label: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{25,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { ruleId: 'secret-aws-access-key', label: 'AWS Access Key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { ruleId: 'secret-google-api-key', label: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { ruleId: 'secret-slack-token', label: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { ruleId: 'secret-stripe-key', label: 'Stripe Secret Key', regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/g },
  { ruleId: 'secret-openrouter-key', label: 'OpenRouter API Key', regex: /\bsk-or-v1-[0-9a-f]{40,}\b/g },
  { ruleId: 'secret-pem-private-key', label: 'Private Key (PEM)', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g },
  { ruleId: 'secret-jwt', label: 'JWT Bearer Token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
];

const PLACEHOLDER_RE =
  /^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|your[_-]|example|placeholder|changeme|dummy|test[_-]?key|xxxx+|redacted|replace[_-]?me)/i;

export function isPlaceholderValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (PLACEHOLDER_RE.test(trimmed)) return true;
  if (/^\*+$/.test(trimmed)) return true;
  return false;
}

export function shannonEntropy(str: string): number {
  if (!str) return 0;
  const counts = new Map<string, number>();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function maskSecret(raw: string): string {
  const clean = raw.trim();
  if (clean.length <= 8) return '***';
  return `${clean.slice(0, 4)}…${clean.slice(-3)} (len=${clean.length})`;
}

function tryBase64Decode(candidate: string): string | undefined {
  if (candidate.length < 16 || candidate.length > 4096) return undefined;
  const normalized = candidate.replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]+=*$/.test(normalized)) return undefined;
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
  try {
    const bin = globalThis.atob(padded);
    // Reject mostly binary data
    let printable = 0;
    for (let i = 0; i < bin.length; i++) {
      const code = bin.charCodeAt(i);
      if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
        printable++;
      }
    }
    if (printable / Math.max(bin.length, 1) < 0.85) return undefined;
    return bin;
  } catch {
    return undefined;
  }
}

/**
 * Decodes URL-encoded and Base64-encoded segments from arbitrary text
 * so fingerprint & secret checks catch obfuscated exfiltration (P1-5).
 */
export function extractDecodedVariants(text: string): Array<{ encoding: 'plain' | 'url_decoded' | 'base64_decoded'; text: string }> {
  const variants: Array<{ encoding: 'plain' | 'url_decoded' | 'base64_decoded'; text: string }> = [
    { encoding: 'plain', text },
  ];

  // URL decode if percent-encoded tokens exist
  if (/%[0-9A-Fa-f]{2}/.test(text)) {
    try {
      const decoded = decodeURIComponent(text.replace(/\+/g, ' '));
      if (decoded !== text) {
        variants.push({ encoding: 'url_decoded', text: decoded });
      }
    } catch {
      // Malformed percent encoding; try segment-wise
      const partial = text.replace(/%[0-9A-Fa-f]{2}/g, (m) => {
        try {
          return decodeURIComponent(m);
        } catch {
          return m;
        }
      });
      if (partial !== text) {
        variants.push({ encoding: 'url_decoded', text: partial });
      }
    }
  }

  // Scan candidate Base64 tokens in plain and URL-decoded text
  const seenB64 = new Set<string>();
  const baseText = variants.map((v) => v.text).join('\n');
  const b64Matches = baseText.match(/[A-Za-z0-9+/_-]{20,}={0,2}/g) ?? [];
  for (const token of b64Matches.slice(0, 40)) {
    if (seenB64.has(token)) continue;
    seenB64.add(token);
    const decoded = tryBase64Decode(token);
    if (decoded && decoded.length >= 10) {
      variants.push({ encoding: 'base64_decoded', text: decoded });
    }
  }

  return variants;
}

export function detectSecretsInText(text: string): SecretMatch[] {
  if (!text || text.length < 8) return [];
  const matches: SecretMatch[] = [];
  const seen = new Set<string>();

  for (const variant of extractDecodedVariants(text)) {
    for (const pat of SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = pat.regex.exec(variant.text)) !== null) {
        const hit = m[0];
        if (isPlaceholderValue(hit)) continue;
        const key = `${pat.ruleId}:${hit.slice(0, 8)}:${hit.length}`;
        if (seen.has(key)) continue;
        seen.add(key);
        matches.push({
          ruleId: pat.ruleId,
          label: pat.label,
          encoding: variant.encoding,
          redactedPreview: maskSecret(hit),
        });
      }
    }
  }
  return matches;
}

const SENSITIVE_ENV_NAME_RE = /(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE|COOKIE|BEARER|PAT)$/i;

export function detectPlaintextEnvSecret(envName: string, envValue: string): SecretMatch | undefined {
  if (isPlaceholderValue(envValue)) return undefined;
  const direct = detectSecretsInText(envValue);
  if (direct.length > 0) return direct[0];

  if (SENSITIVE_ENV_NAME_RE.test(envName) && envValue.trim().length >= 16) {
    const ent = shannonEntropy(envValue.trim());
    if (ent >= 3.3) {
      return {
        ruleId: 'secret-high-entropy-env',
        label: `High-entropy credential in ${envName}`,
        encoding: 'plain',
        redactedPreview: maskSecret(envValue),
      };
    }
  }
  return undefined;
}

const CANARY_LOG_RE = /\b(?:PASSARCH_CANARY|CANARY|SECRET|TOK|KEY)_[A-Za-z0-9_-]{6,}\b/g;

/**
 * Redacts detected secrets (plaintext, Base64-encoded, and URL-encoded), canary markers,
 * and sensitive JSON fields before writing to local JSONL audit logs.
 */
export function redactForLog(value: unknown, maxLen = 280): string {
  let raw: string;
  try {
    raw = typeof value === 'string' ? value : JSON.stringify(value);
  } catch {
    raw = String(value);
  }
  let sanitized = raw;
  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    sanitized = sanitized.replace(pat.regex, (m) => `[REDACTED:${pat.ruleId}:${m.length}]`);
  }
  // Redact plaintext canary / sensitive token markers
  CANARY_LOG_RE.lastIndex = 0;
  sanitized = sanitized.replace(CANARY_LOG_RE, (m) => `[REDACTED:canary:${m.length}]`);

  // Redact Base64 segments whose decoded payload contains secrets or canary markers
  sanitized = sanitized.replace(/[A-Za-z0-9+/_-]{20,}={0,2}/g, (tok) => {
    const decoded = tryBase64Decode(tok);
    if (!decoded) return tok;
    CANARY_LOG_RE.lastIndex = 0;
    if (CANARY_LOG_RE.test(decoded) || detectSecretsInText(decoded).length > 0) {
      return `[REDACTED:base64-secret:${tok.length}]`;
    }
    return tok;
  });

  // Redact URL-encoded segments whose decoded payload contains secrets or canary markers
  sanitized = sanitized.replace(/(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_.-]){16,}/g, (seg) => {
    if (!seg.includes('%')) return seg;
    try {
      const decoded = decodeURIComponent(seg);
      CANARY_LOG_RE.lastIndex = 0;
      if (CANARY_LOG_RE.test(decoded) || detectSecretsInText(decoded).length > 0) {
        return `[REDACTED:urlencoded-secret:${seg.length}]`;
      }
    } catch {
      // ignore invalid percent sequence
    }
    return seg;
  });

  // Also redact obvious password/token JSON fields
  sanitized = sanitized.replace(
    /("(?:password|token|api[_-]?key|secret|authorization|cookie|private[_-]?key)"\s*:\s*")([^"]{6,})(")/gi,
    '$1[REDACTED]$3',
  );
  if (sanitized.length > maxLen) {
    return `${sanitized.slice(0, maxLen)}…[truncated]`;
  }
  return sanitized;
}
