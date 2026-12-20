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
 * Uses an in-process async queue per target file paired with a cross-process exclusive lockfile
 * (no blocking Atomics.wait) so concurrent hooks and `passarch wrap` processes never lose updates.
 */

export class MalformedLockfileError extends Error {
  public readonly lockPath: string;
  constructor(lockPath: string, detail: string) {
    super(`Malformed Passarch lockfile at ${lockPath}: ${detail}`);
    this.name = 'MalformedLockfileError';
    this.lockPath = lockPath;
  }
}

export class StateLockTimeoutError extends Error {
  public readonly lockPath: string;
  constructor(lockPath: string, timeoutMs: number) {
    super(`Timed out after ${timeoutMs}ms waiting for exclusive lock ${lockPath}`);
    this.name = 'StateLockTimeoutError';
    this.lockPath = lockPath;
  }
}

const inProcessQueues = new Map<string, Promise<unknown>>();

function runQueued<T>(queueKey: string, task: () => Promise<T>): Promise<T> {
  const prev = inProcessQueues.get(queueKey) ?? Promise.resolve();
  const next = prev.catch(() => undefined).then(task);
  const tracked = next.then(
    () => undefined,
    () => undefined,
  );
  const cleanup = tracked.finally(() => {
    if (inProcessQueues.get(queueKey) === cleanup) {
      inProcessQueues.delete(queueKey);
    }
  });
  inProcessQueues.set(queueKey, cleanup);
  return next;
}

function sleepAsync(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function withExclusiveFileLock<T>(
  targetFile: string,
  fn: () => Promise<T> | T,
  timeoutMs = 5000,
): Promise<T> {
  const resolved = path.resolve(targetFile);
  return runQueued(resolved, async () => {
    ensureDir(path.dirname(resolved));
    const lockPath = `${resolved}.lock`;
    const deadline = Date.now() + timeoutMs;
    let lockFd: number | undefined;

    while (true) {
      try {
        lockFd = fs.openSync(lockPath, 'wx');
        break;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code !== 'EEXIST') throw err;
        // Clear stale lock older than 10 seconds
        try {
          const stat = fs.statSync(lockPath);
          if (Date.now() - stat.mtimeMs > 10_000) {
            fs.unlinkSync(lockPath);
            continue;
          }
        } catch {
          // race with holder releasing lock
        }
        if (Date.now() >= deadline) {
          throw new StateLockTimeoutError(lockPath, timeoutMs);
        }
        await sleepAsync(15);
      }
    }

    try {
      return await fn();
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
  });
}

function atomicWriteJson(filePath: string, data: unknown): void {
  ensureDir(path.dirname(filePath));
  const tmp = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, filePath);
}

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
  return path.join(cwd, 'passarch.lock.json');
}

/**
 * Loads an existing lockfile. Returns `undefined` ONLY when the file does not exist.
 * Throws `MalformedLockfileError` if the file exists but cannot be parsed or lacks `servers`.
 */
export function loadLockfile(lockPath: string): PassarchLockfile | undefined {
  if (!fs.existsSync(lockPath)) return undefined;
  let raw: string;
  try {
    raw = fs.readFileSync(lockPath, 'utf8');
  } catch (err) {
    throw new MalformedLockfileError(lockPath, (err as Error).message);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new MalformedLockfileError(lockPath, (err as Error).message);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new MalformedLockfileError(lockPath, 'Root JSON value must be an object.');
  }
  const obj = parsed as Record<string, unknown>;
  if (!obj.servers || typeof obj.servers !== 'object' || Array.isArray(obj.servers)) {
    throw new MalformedLockfileError(lockPath, 'Missing or invalid "servers" map.');
  }
  return parsed as PassarchLockfile;
}

export function saveLockfile(lockPath: string, lockfile: PassarchLockfile): void {
  lockfile.updatedAt = new Date().toISOString();
  atomicWriteJson(lockPath, lockfile);
}

export function loadOrCreateLockfile(lockPath: string): PassarchLockfile {
  return loadLockfile(lockPath) ?? createEmptyLockfile();
}

/**
 * Atomic cross-process locked read-modify-write on passarch.lock.json (P1-02).
 * Never silently wipes malformed lockfiles and prevents interleaved TOFU overwrites.
 */
export async function updateLockfile<T>(
  lockPath: string,
  fn: (lockfile: PassarchLockfile) => Promise<{ save: boolean; result: T }> | { save: boolean; result: T },
): Promise<T> {
  return withExclusiveFileLock(lockPath, async () => {
    const lockfile = loadOrCreateLockfile(lockPath);
    const { save, result } = await fn(lockfile);
    if (save) {
      saveLockfile(lockPath, lockfile);
    }
    return result;
  });
}

function sanitizeSessionFileName(sessionId: string): string {
  return sessionId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80) || 'default';
}

function getSessionStatePath(sessionId: string): string {
  const dir = path.join(getPassarchHomeDir(), 'state');
  ensureDir(dir);
  return path.join(dir, `${sanitizeSessionFileName(sessionId)}.json`);
}

/**
 * Cross-process + in-process atomic read-modify-write on shared session state (P1-01).
 */
export async function withSessionState<T>(
  sessionId: string,
  fn: (state: SessionTaintState) => Promise<T> | T,
  timeoutMs = 5000,
): Promise<T> {
  const filePath = getSessionStatePath(sessionId);
  return withExclusiveFileLock(
    filePath,
    async () => {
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
      atomicWriteJson(filePath, state);
      return result;
    },
    timeoutMs,
  );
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
