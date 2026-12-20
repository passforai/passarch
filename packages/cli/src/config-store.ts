import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import YAML from 'yaml';
import {
  createEmptyLockfile,
  createSessionState,
  DEFAULT_PASSARCH_CONFIG,
  type AuditLogEntry,
  type PassarchConfig,
  type PassarchLockfile,
  type SessionTaintState,
} from '@passforai/passarch-core';

/**
 * Shared Local State Store, Config Loader, TOFU Lockfile Store, and Rotating JSONL Logger.
 * Enables Claude Code Hooks, Cursor Hooks, and multiple `passarch wrap` processes to
 * share one consistent taint & approval state per session without a heavy background server.
 */

export function getPassarchHomeDir(): string {
  const override = process.env.PASSARCH_HOME;
  if (override && override.trim()) return path.resolve(override.trim());
  return path.join(os.homedir(), '.passarch');
}

export function ensureDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true });
}

export function loadPassarchConfig(cwd = process.cwd()): PassarchConfig {
  const candidates = [
    path.join(cwd, 'passarch.yaml'),
    path.join(cwd, 'passarch.yml'),
    path.join(cwd, '.passarch.yaml'),
    path.join(getPassarchHomeDir(), 'config.yaml'),
  ];
  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    try {
      const raw = fs.readFileSync(file, 'utf8');
      const parsed = YAML.parse(raw) as Partial<PassarchConfig> | null;
      if (parsed && typeof parsed === 'object') {
        return {
          ...DEFAULT_PASSARCH_CONFIG,
          ...parsed,
          allowedDestinations: [
            ...new Set([
              ...DEFAULT_PASSARCH_CONFIG.allowedDestinations,
              ...(parsed.allowedDestinations ?? []),
            ]),
          ],
          sensitivePathPatterns:
            parsed.sensitivePathPatterns && parsed.sensitivePathPatterns.length > 0
              ? parsed.sensitivePathPatterns
              : DEFAULT_PASSARCH_CONFIG.sensitivePathPatterns,
        };
      }
    } catch {
      // Fall through to default config
    }
  }
  return { ...DEFAULT_PASSARCH_CONFIG };
}

export function writeDefaultConfigFile(targetPath: string): void {
  const sample = `# Passarch minimal override config (only list customizations; curated defaults apply automatically)
# Mode: observe (log only, never interrupt) | confirm (pause on red/yellow lines) | enforce (block red lines)
mode: observe

# Trusted outbound destinations (domains, wildcard *.example.com, or github.com/owner/repo)
allowedDestinations:
  - localhost
  - 127.0.0.1
  # - github.com/your-org/your-repo

# Taint decay for long-lived MCP wrap processes without per-conversation session_id
taintDecayMinutes: 15
taintDecayCalls: 25

# Local redacted audit log retention (days)
logRetentionDays: 14
`;
  ensureDir(path.dirname(targetPath));
  fs.writeFileSync(targetPath, sample, 'utf8');
}

export function resolveLockfilePath(cwd = process.cwd(), explicit?: string): string {
  if (explicit) return path.resolve(explicit);
  const localLock = path.join(cwd, 'passarch.lock.json');
  if (fs.existsSync(localLock)) return localLock;
  return localLock;
}

export function loadLockfile(lockPath: string): PassarchLockfile | undefined {
  if (!fs.existsSync(lockPath)) return undefined;
  try {
    return JSON.parse(fs.readFileSync(lockPath, 'utf8')) as PassarchLockfile;
  } catch {
    return undefined;
  }
}

export function saveLockfile(lockPath: string, lockfile: PassarchLockfile): void {
  ensureDir(path.dirname(lockPath));
  lockfile.updatedAt = new Date().toISOString();
  const tmp = `${lockPath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(lockfile, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, lockPath);
}

export function loadOrCreateLockfile(lockPath: string): PassarchLockfile {
  return loadLockfile(lockPath) ?? createEmptyLockfile();
}

function sanitizeSessionFileName(sessionId: string): string {
  return sessionId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80) || 'default';
}

function getSessionStatePath(sessionId: string): string {
  const dir = path.join(getPassarchHomeDir(), 'state');
  ensureDir(dir);
  return path.join(dir, `${sanitizeSessionFileName(sessionId)}.json`);
}

function sleepSync(ms: number): void {
  const buf = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(buf, 0, 0, ms);
}

/**
 * Cross-process atomic read-modify-write on shared session state using an exclusive lockfile.
 */
export async function withSessionState<T>(
  sessionId: string,
  fn: (state: SessionTaintState) => Promise<T> | T,
): Promise<T> {
  const filePath = getSessionStatePath(sessionId);
  const lockPath = `${filePath}.lock`;
  let lockFd: number | undefined;

  for (let attempt = 0; attempt < 40; attempt++) {
    try {
      lockFd = fs.openSync(lockPath, 'wx');
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EEXIST') {
        // Clear stale lock older than 10 seconds
        try {
          const stat = fs.statSync(lockPath);
          if (Date.now() - stat.mtimeMs > 10_000) {
            fs.unlinkSync(lockPath);
            continue;
          }
        } catch {
          // ignore race
        }
        sleepSync(25);
        continue;
      }
      throw err;
    }
  }

  try {
    let state: SessionTaintState;
    if (fs.existsSync(filePath)) {
      try {
        state = JSON.parse(fs.readFileSync(filePath, 'utf8')) as SessionTaintState;
      } catch {
        state = createSessionState(sessionId);
      }
    } else {
      state = createSessionState(sessionId);
    }

    const result = await fn(state);

    const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), 'utf8');
    fs.renameSync(tmp, filePath);
    return result;
  } finally {
    if (lockFd !== undefined) {
      try {
        fs.closeSync(lockFd);
      } catch {
        // ignore
      }
      try {
        fs.unlinkSync(lockPath);
      } catch {
        // ignore
      }
    }
  }
}

export function listSessionIds(): string[] {
  const dir = path.join(getPassarchHomeDir(), 'state');
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith('.json'))
    .map((f) => f.slice(0, -5));
}

export function appendAuditLog(entry: AuditLogEntry, retentionDays = 14): void {
  const dir = path.join(getPassarchHomeDir(), 'logs');
  ensureDir(dir);
  const day = entry.timestamp.slice(0, 10);
  const logFile = path.join(dir, `${day}.jsonl`);
  fs.appendFileSync(logFile, JSON.stringify(entry) + '\n', 'utf8');

  // Lightweight retention cleanup (P1-15)
  try {
    const cutoff = Date.now() - Math.max(1, retentionDays) * 86_400_000;
    for (const file of fs.readdirSync(dir)) {
      if (!file.endsWith('.jsonl')) continue;
      const full = path.join(dir, file);
      const stat = fs.statSync(full);
      if (stat.mtimeMs < cutoff) {
        fs.unlinkSync(full);
      }
    }
  } catch {
    // Non-fatal
  }
}

export function readAuditLogs(options?: { limit?: number; action?: string; ruleId?: string }): AuditLogEntry[] {
  const dir = path.join(getPassarchHomeDir(), 'logs');
  if (!fs.existsSync(dir)) return [];
  const files = fs
    .readdirSync(dir)
    .filter((f) => f.endsWith('.jsonl'))
    .sort()
    .reverse();

  const entries: AuditLogEntry[] = [];
  for (const file of files) {
    const lines = fs.readFileSync(path.join(dir, file), 'utf8').split(/\r?\n/).filter(Boolean);
    for (let i = lines.length - 1; i >= 0; i--) {
      try {
        const parsed = JSON.parse(lines[i]!) as AuditLogEntry;
        if (options?.action && parsed.action !== options.action && parsed.effectiveAction !== options.action) {
          continue;
        }
        if (options?.ruleId && parsed.ruleId !== options.ruleId) continue;
        entries.push(parsed);
        if (options?.limit && entries.length >= options.limit) return entries;
      } catch {
        // skip malformed line
      }
    }
  }
  return entries;
}
