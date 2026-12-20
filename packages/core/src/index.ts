export * from './types.js';
export * from './crypto.js';
export * from './registry/capabilities.js';
export * from './scanner/secrets.js';
export * from './scanner/poisoning.js';
export * from './scanner/config-parser.js';
export * from './scanner/audit.js';
export * from './graph/trifecta.js';
export * from './policy/taint.js';
export * from './lockfile/lock.js';

import type { ConfidenceInterval } from './types.js';

/**
 * Wilson score 95% confidence interval for binomial proportions (z = 1.959964).
 * Provides honest statistical uncertainty bounds on small-N benchmarks (addresses P0-10).
 */
export function wilsonConfidenceInterval(successes: number, total: number, z = 1.959964): ConfidenceInterval {
  if (total <= 0) {
    return { point: 0, low: 0, high: 0, n: 0 };
  }
  const p = successes / total;
  const z2 = z * z;
  const denom = 1 + z2 / total;
  const center = (p + z2 / (2 * total)) / denom;
  const half = (z * Math.sqrt((p * (1 - p) + z2 / (4 * total)) / total)) / denom;
  return {
    point: Math.round(p * 1000) / 1000,
    low: Math.max(0, Math.round((center - half) * 1000) / 1000),
    high: Math.min(1, Math.round((center + half) * 1000) / 1000),
    n: total,
  };
}
