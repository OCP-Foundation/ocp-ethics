/**
 * Cascade Circuit Breaker — pauses propagation at CASCADE_THRESHOLD_AGENTS
 * unique agents within CASCADE_THRESHOLD_HOURS. Port of sdk/python cascade.py.
 */
import {
  CASCADE_PAUSE_MINUTES, CASCADE_THRESHOLD_AGENTS, CASCADE_THRESHOLD_HOURS,
} from './constants';
import { nowSeconds, sha256Hex, utf8 } from './util';

export interface CascadeEvent {
  messageId: string;
  agentCount: number;
  /** seconds since epoch */
  triggeredAt: number;
  /** seconds since epoch */
  pauseUntil: number;
  cleared: boolean;
  clearedBy?: string | null;
}

/** Stable key for message content (a sender-chosen message_id is trivially varied). */
export function contentKey(content: string | Uint8Array): string {
  return 'sha256:' + sha256Hex(typeof content === 'string' ? utf8(content) : content);
}

export interface CascadeOptions {
  thresholdAgents?: number;
  windowHours?: number;
  pauseMinutes?: number;
  /** seconds clock */
  clock?: () => number;
}

/**
 * Monitors message propagation velocity; pauses at the threshold.
 * Propagation is tracked per key: `contentHash` when supplied (recommended,
 * see `contentKey`), otherwise the message id.
 */
export class CascadeCircuitBreaker {
  static readonly MAX_TRACKED_KEYS = 50000;
  readonly threshold: number;
  readonly window: number;
  readonly pauseDuration: number;
  private readonly clock: () => number;
  private propagations = new Map<string, Array<[string, number]>>();
  private activePauses = new Map<string, CascadeEvent>();

  constructor(options: CascadeOptions = {}) {
    this.threshold = options.thresholdAgents ?? CASCADE_THRESHOLD_AGENTS;
    this.window = (options.windowHours ?? CASCADE_THRESHOLD_HOURS) * 3600;
    this.pauseDuration = (options.pauseMinutes ?? CASCADE_PAUSE_MINUTES) * 60;
    this.clock = options.clock ?? nowSeconds;
    if (!(this.threshold >= 1)) throw new Error('thresholdAgents must be >= 1');
  }

  private static key(messageId: string, contentHash?: string | null): string {
    return contentHash || messageId;
  }

  private prune(key: string, now: number): void {
    const entries = this.propagations.get(key);
    if (!entries) return;
    const cutoff = now - this.window;
    const kept = entries.filter(([, t]) => t > cutoff);
    if (kept.length) this.propagations.set(key, kept);
    else this.propagations.delete(key);
  }

  /** Drop expired entries globally; if still too large evict least-recently-active keys. */
  evictStale(now: number = this.clock()): void {
    for (const k of [...this.propagations.keys()]) this.prune(k, now);
    for (const [k, ev] of [...this.activePauses]) {
      if (ev.cleared || now >= ev.pauseUntil) this.activePauses.delete(k);
    }
    const excess = this.propagations.size - CascadeCircuitBreaker.MAX_TRACKED_KEYS;
    if (excess > 0) {
      const last = (k: string) => { const e = this.propagations.get(k)!; return e[e.length - 1][1]; };
      const order = [...this.propagations.keys()].sort((a, b) => last(a) - last(b));
      for (const k of order.slice(0, excess)) this.propagations.delete(k);
    }
  }

  recordPropagation(messageId: string, agentId: string, contentHash?: string | null): void {
    const now = this.clock();
    const key = CascadeCircuitBreaker.key(messageId, contentHash);
    if (!this.propagations.has(key) && this.propagations.size >= CascadeCircuitBreaker.MAX_TRACKED_KEYS) {
      this.evictStale(now);
    }
    const list = this.propagations.get(key) ?? [];
    list.push([agentId, now]);
    this.propagations.set(key, list);
    this.prune(key, now);
  }

  /** True if the message is paused (blocked). */
  async check(messageId: string, contentHash?: string | null): Promise<boolean> {
    const now = this.clock();
    const key = CascadeCircuitBreaker.key(messageId, contentHash);
    this.prune(key, now);

    const event = this.activePauses.get(key);
    if (event) {
      if (event.cleared) {
        this.activePauses.delete(key);
        this.propagations.delete(key);
        return false;
      }
      if (now < event.pauseUntil) return true;
      // pause expired: forget stale propagation list so it cannot re-trigger
      this.activePauses.delete(key);
      this.propagations.delete(key);
      return false;
    }

    const unique = new Set((this.propagations.get(key) ?? []).map(([a]) => a));
    if (unique.size >= this.threshold) {
      this.activePauses.set(key, {
        messageId: key, agentCount: unique.size, triggeredAt: now,
        pauseUntil: now + this.pauseDuration, cleared: false,
      });
      return true;
    }
    return false;
  }

  /** Manually clear a pause (originator confirmation); resets history so stale entries cannot re-trigger. */
  clearPause(messageId: string, clearedBy: string, contentHash?: string | null): void {
    if (!clearedBy || typeof clearedBy !== 'string') throw new Error('clearedBy is required');
    const key = CascadeCircuitBreaker.key(messageId, contentHash);
    const ev = this.activePauses.get(key);
    if (ev) {
      ev.cleared = true;
      ev.clearedBy = clearedBy;
      this.propagations.delete(key);
    }
  }

  getActiveCascades(): CascadeEvent[] {
    const now = this.clock();
    this.evictStale(now);
    return [...this.activePauses.values()].filter((e) => !e.cleared && now < e.pauseUntil).map((e) => ({ ...e }));
  }

  /** Forget all propagation history and pauses. */
  reset(): void {
    this.propagations.clear();
    this.activePauses.clear();
  }

  /** Number of tracked propagation keys (diagnostics). */
  get trackedKeys(): number {
    return this.propagations.size;
  }
}
