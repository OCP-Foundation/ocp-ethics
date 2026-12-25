/**
 * Ethics Audit Log — SHA3-256 chained, optionally signed (TypeScript).
 *
 * Implements specs/CANONICAL.md byte for byte (reference: Python eal.py,
 * conformance: sdk/test-vectors/eal_vectors.json):
 *   - snake_case field names, keys sorted by code point, no whitespace
 *   - ensure_ascii escaping (lowercase \uXXXX, surrogate pairs for astral)
 *   - null/undefined object members omitted, null array elements kept
 *   - floats forbidden (integers within +/-(2^53-1) or bigint only)
 *   - entry_hash covers every field INCLUDING the signature
 *   - signature covers the canonical JSON WITHOUT the signature field
 */
import {
  EALIntegrityError, Obj, cmpCodePoints, deepCopy, isObj, randomUUID, sha3_256Hex, utf8,
} from './util';
import { formatTimestamp, parseTimestamp, utcNowTimestamp } from './constants';

export { EALIntegrityError };

export const GENESIS_HASH = '0'.repeat(64);

/** Fixed field set of the canonical entry (specs/CANONICAL.md section 3.1). */
export const ENTRY_FIELDS = [
  'eal_id', 'prev_hash', 'timestamp', 'message_id', 'message_type',
  'sender', 'receiver', 'evl_checks_performed', 'evl_result', 'evl_code',
  'evl_reason', 'remediation_hint', 'warnings', 'node_id',
  'cascade_event', 'sanctions_check', 'power_dynamics_flag',
  'notification_required', 'generation_count_observed', 'signature',
] as const;

/** Fields callers may supply through `EAL.log(..., extra)`. */
export const ALLOWED_EXTRA_FIELDS = [
  'cascade_event', 'sanctions_check', 'power_dynamics_flag',
  'notification_required', 'generation_count_observed',
] as const;

// ---------------------------------------------------------------------------
// Canonical serialisation
// ---------------------------------------------------------------------------

export interface CanonicalOptions {
  /** Drop null/undefined object members (spec default). */
  pruneNull?: boolean;
  /** Permit non-integer numbers (NOT canonical; used only for legacy task hashes). */
  allowFloat?: boolean;
}

function escapeString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    switch (c) {
      case 0x22: out += '\\"'; break;
      case 0x5c: out += '\\\\'; break;
      case 0x08: out += '\\b'; break;
      case 0x0c: out += '\\f'; break;
      case 0x0a: out += '\\n'; break;
      case 0x0d: out += '\\r'; break;
      case 0x09: out += '\\t'; break;
      default:
        if (c < 0x20 || c > 0x7e) out += '\\u' + c.toString(16).padStart(4, '0');
        else out += s[i];
    }
  }
  return out + '"';
}

function ser(v: unknown, o: CanonicalOptions, depth: number): string {
  if (depth > 200) throw new Error('canonical JSON: nesting too deep');
  if (v === null) return 'null';
  switch (typeof v) {
    case 'string': return escapeString(v);
    case 'boolean': return v ? 'true' : 'false';
    case 'bigint': return v.toString();
    case 'number':
      if (!Number.isFinite(v)) throw new Error('NaN/Infinity are not permitted in canonical JSON');
      if (!Number.isInteger(v)) {
        if (o.allowFloat) return String(v);
        throw new Error('floating point numbers are not permitted in canonical JSON');
      }
      if (!Number.isSafeInteger(v)) {
        throw new Error('integers beyond +/-(2^53-1) must be passed as bigint');
      }
      return String(v === 0 ? 0 : v); // normalise -0
    case 'object': {
      if (Array.isArray(v)) {
        return '[' + v.map((x) => {
          if (x === undefined) throw new Error('undefined array element in canonical JSON');
          return ser(x, o, depth + 1);
        }).join(',') + ']';
      }
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) {
        throw new Error('unsupported object type in canonical JSON');
      }
      const rec = v as Obj;
      const keys = Object.keys(rec).filter((k) => {
        if (o.pruneNull === false) return rec[k] !== undefined;
        return rec[k] !== undefined && rec[k] !== null;
      });
      keys.sort(cmpCodePoints);
      return '{' + keys.map((k) => escapeString(k) + ':' + ser(rec[k], o, depth + 1)).join(',') + '}';
    }
    default:
      throw new Error(`unsupported type in canonical JSON: ${typeof v}`);
  }
}

/** Canonical JSON per specs/CANONICAL.md section 1. Throws on non-canonical input. */
export function canonicalJson(obj: unknown, options: CanonicalOptions = {}): string {
  return ser(obj, options, 0);
}

/** lowercase hex SHA3-256 over UTF-8 of the canonical JSON. */
export function canonicalHash(obj: unknown): string {
  return sha3_256Hex(utf8(canonicalJson(obj)));
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

/** Canonical EAL entry (snake_case on the wire in every SDK). */
export interface EALEntry {
  eal_id: string;
  prev_hash: string;
  timestamp: string;
  message_id: string;
  message_type: string;
  sender: string;
  receiver: string;
  evl_checks_performed: string[];
  evl_result: string;
  evl_code?: string | null;
  evl_reason?: string | null;
  remediation_hint?: string | null;
  warnings: string[];
  node_id: string;
  cascade_event?: Obj | null;
  sanctions_check?: Obj | null;
  power_dynamics_flag: boolean;
  notification_required: boolean;
  generation_count_observed?: number | null;
  signature?: string | null;
}

function requireStr(name: string, v: unknown): void {
  if (v === undefined || v === null) return; // absent fields get their defaults
  if (typeof v !== 'string') throw new TypeError(`EAL field ${name} must be a string, got ${Array.isArray(v) ? 'array' : typeof v}`);
}

function requireStrList(name: string, v: unknown): void {
  if (v === undefined || v === null) return;
  if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) throw new TypeError(`EAL field ${name} must be a list of strings`);
}

/**
 * Normalise an entry: fill defaults, canonicalise timestamp, drop empty
 * signature/nulls. Field types are validated (throws TypeError): a non-string
 * must never be coerced into a log string such as '[object Object]'.
 */
export function normalizeEntry(e: Partial<EALEntry>): EALEntry {
  if (!isObj(e)) throw new TypeError('EAL entry must be an object');
  const unknown = Object.keys(e).filter((k) => !(ENTRY_FIELDS as readonly string[]).includes(k));
  if (unknown.length) throw new Error(`unknown EAL entry fields: ${unknown.sort().join(', ')}`);
  for (const k of ['eal_id', 'prev_hash', 'timestamp', 'message_id', 'message_type', 'sender', 'receiver',
    'evl_result', 'evl_code', 'evl_reason', 'remediation_hint', 'node_id', 'signature'] as const) {
    requireStr(k, e[k]);
  }
  requireStrList('evl_checks_performed', e.evl_checks_performed);
  requireStrList('warnings', e.warnings);
  for (const k of ['power_dynamics_flag', 'notification_required'] as const) {
    if (e[k] !== undefined && e[k] !== null && typeof e[k] !== 'boolean') throw new TypeError(`EAL field ${k} must be a boolean`);
  }
  const out: Obj = {
    eal_id: e.eal_id || `eal-${randomUUID()}`,
    prev_hash: e.prev_hash ?? '',
    timestamp: '',
    message_id: e.message_id ?? '',
    message_type: e.message_type ?? '',
    sender: e.sender ?? '',
    receiver: e.receiver ?? '',
    evl_checks_performed: [...(e.evl_checks_performed ?? [])],
    evl_result: e.evl_result ?? '',
    warnings: [...(e.warnings ?? [])],
    node_id: e.node_id ?? '',
    power_dynamics_flag: e.power_dynamics_flag ?? false,
    notification_required: e.notification_required ?? false,
  };
  if (e.timestamp) {
    const ms = parseTimestamp(e.timestamp);
    out.timestamp = ms === null ? e.timestamp : formatTimestamp(ms);
  } else {
    out.timestamp = utcNowTimestamp();
  }
  for (const k of ['evl_code', 'evl_reason', 'remediation_hint'] as const) {
    if (e[k] !== undefined && e[k] !== null) out[k] = e[k];
  }
  for (const k of ['cascade_event', 'sanctions_check'] as const) {
    if (e[k] !== undefined && e[k] !== null) out[k] = deepCopy(e[k]);
  }
  if (e.generation_count_observed !== undefined && e.generation_count_observed !== null) {
    out.generation_count_observed = e.generation_count_observed;
  }
  if (e.signature) out.signature = e.signature;
  return out as unknown as EALEntry;
}

/** Canonical JSON of the full entry (hash input). */
export function entryCanonicalJson(entry: EALEntry): string {
  return canonicalJson(entry);
}

/** Bytes covered by `signature`: canonical JSON without the signature field. */
export function entrySigningBytes(entry: EALEntry): Uint8Array {
  const { signature: _sig, ...rest } = entry as Obj;
  void _sig;
  return utf8(canonicalJson(rest));
}

/** Entry hash (chain link): SHA3-256 of the canonical JSON including `signature`. */
export function computeEntryHash(entry: EALEntry): string {
  return canonicalHash(entry);
}

export type Signer = (bytes: Uint8Array) => string | Promise<string>;
export type SignatureVerifier = (bytes: Uint8Array, signature: string) => boolean | Promise<boolean>;

export interface EALAnchor {
  head: string;
  length: number;
}

export interface EALStorage {
  append(entry: EALEntry): void | Promise<void>;
  load?(): EALEntry[] | Promise<EALEntry[]>;
  getAnchor?(): EALAnchor | null | undefined | Promise<EALAnchor | null | undefined>;
  setAnchor?(anchor: EALAnchor): void | Promise<void>;
}

/** Reference storage backend (append-only list + anchor). */
export class InMemoryEALStorage implements EALStorage {
  entries: EALEntry[] = [];
  private anchor: EALAnchor | null = null;
  append(entry: EALEntry): void {
    this.entries.push(deepCopy(entry));
  }
  load(): EALEntry[] {
    return this.entries.map((e) => deepCopy(e));
  }
  getAnchor(): EALAnchor | null {
    return this.anchor ? { ...this.anchor } : null;
  }
  setAnchor(anchor: EALAnchor): void {
    this.anchor = { ...anchor };
  }
}

export interface EALDecision {
  status?: string;
  checksPerformed?: string[];
  code?: string | null;
  reason?: string | null;
  remediation?: string | null;
  warnings?: string[];
}

export interface EALOptions {
  signer?: Signer;
  verifier?: SignatureVerifier;
  storage?: EALStorage;
}

/** Tiny promise-chain mutex. */
class Mutex {
  private tail: Promise<void> = Promise.resolve();
  async run<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.tail;
    let release!: () => void;
    this.tail = new Promise<void>((r) => { release = r; });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

export class EAL {
  private chain: EALEntry[] = [];
  private lastHash: string = GENESIS_HASH;
  private anchorState: EALAnchor = { head: GENESIS_HASH, length: 0 };
  private readonly lock = new Mutex();
  private loaded: boolean;
  readonly nodeId: string;
  private readonly signer?: Signer;
  private readonly verifier?: SignatureVerifier;
  private readonly storage?: EALStorage;

  constructor(nodeId: string, options: EALOptions = {}) {
    this.nodeId = nodeId;
    this.signer = options.signer;
    this.verifier = options.verifier;
    this.storage = options.storage;
    this.loaded = !this.storage;
  }

  /** Load chain + anchor from storage and resume from the persisted head. */
  async load(): Promise<void> {
    await this.lock.run(() => this.loadLocked());
  }

  private async loadLocked(): Promise<void> {
    if (this.loaded) return;
    const st = this.storage!;
    const raw = st.load ? await st.load() : [];
    const entries = raw.map((e) => normalizeEntry(e));
    const persisted = st.getAnchor ? await st.getAnchor() : null;
    this.chain = entries;
    this.lastHash = entries.length ? computeEntryHash(entries[entries.length - 1]) : GENESIS_HASH;
    this.anchorState = { head: this.lastHash, length: entries.length };
    if (persisted) this.checkAgainstAnchor(persisted);
    await this.verifyEntries();
    this.loaded = true;
  }

  /** Append an entry (serialised by a mutex: no chain forks under concurrency). */
  async log(messageId: string, messageType: string, sender: string, receiver: string,
            evlResult: EALDecision | string, extra: Partial<Pick<EALEntry,
              'cascade_event' | 'sanctions_check' | 'power_dynamics_flag' |
              'notification_required' | 'generation_count_observed'>> = {}): Promise<EALEntry> {
    const bad = Object.keys(extra).filter((k) => !(ALLOWED_EXTRA_FIELDS as readonly string[]).includes(k));
    if (bad.length) throw new Error(`fields may not be supplied to EAL.log: ${bad.sort().join(', ')}`);

    return this.lock.run(async () => {
      await this.loadLocked();
      if (typeof evlResult !== 'string' && !isObj(evlResult)) {
        throw new TypeError('evlResult must be a string or a decision object');
      }
      const r: EALDecision = typeof evlResult === 'string' ? { status: evlResult } : evlResult;
      if (typeof r.status !== 'string' || !r.status) throw new TypeError('EAL decision status must be a non-empty string');
      for (const [n, v] of [['code', r.code], ['reason', r.reason], ['remediation', r.remediation]] as const) {
        if (v !== undefined && v !== null && typeof v !== 'string') throw new TypeError(`EAL decision ${n} must be a string`);
      }
      for (const [n, v] of [['checksPerformed', r.checksPerformed], ['warnings', r.warnings]] as const) {
        if (v !== undefined && v !== null && (!Array.isArray(v) || !v.every((x) => typeof x === 'string'))) {
          throw new TypeError(`EAL decision ${n} must be a list of strings`);
        }
      }
      for (const [n, v] of [['messageId', messageId], ['messageType', messageType], ['sender', sender],
        ['receiver', receiver]] as const) {
        if (typeof v !== 'string') throw new TypeError(`EAL log ${n} must be a string`);
      }
      const entry = normalizeEntry({
        prev_hash: this.lastHash,
        message_id: messageId,
        message_type: messageType,
        sender,
        receiver,
        evl_checks_performed: [...(r.checksPerformed ?? [])],
        evl_result: r.status,
        evl_code: r.code || null,
        evl_reason: r.reason ?? null,
        remediation_hint: r.remediation ?? null,
        warnings: [...(r.warnings ?? [])],
        node_id: this.nodeId,
        ...deepCopy(extra),
      });
      if (this.signer) {
        const sig = await this.signer(entrySigningBytes(entry));
        if (typeof sig !== 'string' || sig === '') {
          // A signer that "succeeds" with nothing must not silently produce an unsigned entry.
          throw new Error('EAL signer returned an empty or non-string signature; entry not written');
        }
        entry.signature = sig;
      }
      const newHash = computeEntryHash(entry); // also validates canonical types

      // Persist first: if storage fails nothing in memory changes.
      if (this.storage) await this.storage.append(entry);
      this.chain.push(entry);
      this.lastHash = newHash;
      this.anchorState = { head: newHash, length: this.chain.length };
      if (this.storage?.setAnchor) await this.storage.setAnchor({ ...this.anchorState });
      return deepCopy(entry);
    });
  }

  /** Current (head hash, length) — pin this externally. */
  anchor(): EALAnchor {
    return { ...this.anchorState };
  }

  private checkAgainstAnchor(anchor: EALAnchor): void {
    const { head, length } = anchor ?? ({} as EALAnchor);
    if (typeof head !== 'string' || typeof length !== 'number') {
      throw new EALIntegrityError('Malformed anchor');
    }
    const actualHead = this.chain.length ? computeEntryHash(this.chain[this.chain.length - 1]) : GENESIS_HASH;
    if (this.chain.length < length) {
      throw new EALIntegrityError(`Chain truncated: ${this.chain.length} entries, anchor expects ${length}`);
    }
    if (this.chain.length === length && actualHead !== head) {
      throw new EALIntegrityError('Chain head does not match anchor (last entry altered)');
    }
    if (this.chain.length > length) {
      // Entries beyond the anchor are legitimate appends only if the entry at
      // `length` links to the anchored head.
      if (this.chain[length].prev_hash !== head) {
        throw new EALIntegrityError('Chain does not extend anchored head');
      }
    }
  }

  private async verifyEntries(): Promise<string> {
    let prev = GENESIS_HASH;
    for (const entry of this.chain) {
      if (entry.prev_hash !== prev) {
        throw new EALIntegrityError(
          `Chain break at ${entry.eal_id}: expected prev_hash ${prev.slice(0, 16)}..., got ${String(entry.prev_hash).slice(0, 16)}...`);
      }
      if (this.verifier) {
        let ok = false;
        if (entry.signature) {
          try {
            ok = Boolean(await this.verifier(entrySigningBytes(entry), entry.signature));
          } catch {
            ok = false;
          }
        }
        if (!ok) throw new EALIntegrityError(`Invalid or missing signature at ${entry.eal_id}`);
      }
      prev = computeEntryHash(entry);
    }
    return prev;
  }

  /**
   * Verify linkage, signatures (when a verifier is configured) and the head.
   * `anchor` optionally overrides the tracked anchor with an externally
   * pinned {head, length}. Resolves true or throws EALIntegrityError.
   */
  async verifyChain(anchor?: EALAnchor): Promise<boolean> {
    return this.lock.run(async () => {
      const head = await this.verifyEntries();
      if (head !== this.lastHash) {
        throw new EALIntegrityError('Chain head mismatch: last entry altered or tail truncated');
      }
      this.checkAgainstAnchor(anchor ?? this.anchorState);
      return true;
    });
  }

  /** Query (newest first). Returns copies. */
  async query(filter: { sender?: string; receiver?: string; evlResult?: string; limit?: number; since?: string } = {}): Promise<EALEntry[]> {
    const limit = filter.limit ?? 100;
    if (limit <= 0) return [];
    const since = filter.since ? parseTimestamp(filter.since) : null;
    const results: EALEntry[] = [];
    for (let i = this.chain.length - 1; i >= 0; i--) {
      const e = this.chain[i];
      if (filter.sender && e.sender !== filter.sender) continue;
      if (filter.receiver && e.receiver !== filter.receiver) continue;
      if (filter.evlResult && e.evl_result !== filter.evlResult) continue;
      if (since !== null) {
        const ts = parseTimestamp(e.timestamp);
        if (ts !== null && ts < since) break;
      }
      results.push(deepCopy(e));
      if (results.length >= limit) break;
    }
    return results;
  }

  get length(): number { return this.chain.length; }
  get lastEntry(): EALEntry | undefined {
    const e = this.chain[this.chain.length - 1];
    return e ? deepCopy(e) : undefined;
  }
  /** Copies of all entries (oldest first). */
  get entries(): EALEntry[] { return this.chain.map((e) => deepCopy(e)); }
}
