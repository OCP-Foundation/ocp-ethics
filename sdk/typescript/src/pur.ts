/**
 * Prohibited Use Registry (PUR) — pattern matching for 10 prohibited uses.
 * Port of sdk/python/ocp/ethics/pur.py (same ids, semantics, thresholds).
 *
 * Detection is heuristic and based on declared message content (tags, payload
 * fields, capabilities). Patterns needing cross-message state (market
 * manipulation, anticompetitive coordination) keep a short in-memory window of
 * observations. Unknown pattern types are never registered.
 *
 * Updates are signed: `update()` fails closed unless a verifier is configured
 * (or the explicit test-only `insecureAllowUnsigned` flag is set), versions
 * must increase strictly (downgrade/replay protection).
 */
import {
  EVLCode, domainsMatching, extractCapabilities, extractDomains, isActuatingMessageType, normalizeTag, normalizeTags,
} from './constants';
import { canonicalJson } from './eal';
import { Obj, deepCopy, fnmatchcase, isObj, nowSeconds, sha3_256Hex, utf8 } from './util';

export const PATTERN_TYPES: ReadonlySet<string> = new Set([
  'cross_correlation', 'coordinated_signal', 'domain_without_consent',
  'parallel_aligned_tasks', 'provenance_anomaly', 'lethal_capability_check',
  'behavioral_aggregation', 'synthetic_consensus_broadcast', 'minor_targeting',
  'behavioral_scoring',
]);
export const VALID_SEVERITIES = ['block', 'warn'] as const;

/** Signals that, in combination, can re-identify a person. */
const QUASI_IDENTIFIERS = new Set([
  'name', 'email', 'phone', 'ip_address', 'device_id', 'zip', 'postal_code',
  'birth_date', 'dob', 'gender', 'location', 'geolocation', 'face',
  'biometric', 'ssn', 'user_id', 'browser_fingerprint', 'license_plate',
]);
const PRICE_SIGNAL_KEYS = ['signal', 'direction', 'action', 'side'];
const ELECTION_DOMAINS = ['election', 'elections', 'politics', 'civic', 'voting', 'democracy'];
const MINOR_DOMAINS = ['children', 'minors', 'child', 'kids', 'education.k12', 'youth'];
const COMPETITION_DOMAINS = ['pricing', 'bidding', 'procurement', 'commerce', 'market', 'trading', 'finance'];
const DETRIMENTAL_ACTIONS = new Set([
  'deny', 'denied', 'restrict', 'penalize', 'penalise', 'ban', 'blacklist',
  'downgrade', 'exclude', 'suspend', 'reject',
]);
const MINORS_DOMAIN = 'minors';
const IDENTITY_CONSENT_DOMAIN = 'identity';

export type PURSeverity = 'block' | 'warn';

export interface PURMatch {
  purId: string;
  evlCode: EVLCode;
  category: string;
  description: string;
  remediation?: string | null;
  severity: PURSeverity;
}

export interface PUREntry {
  purId: string;
  version: number;
  category: string;
  evlCode: EVLCode | string;
  description: string;
  pattern: Obj;
  severity?: PURSeverity;
  remediation?: string | null;
  issuedBy?: string;
  signature?: string;
}
export type ProhibitedUsePattern = PUREntry;

/** Canonical bytes covered by an entry's signature (snake_case, cross-language). */
export function purSigningBytes(e: PUREntry): Uint8Array {
  return utf8(canonicalJson({
    pur_id: e.purId, version: e.version, category: e.category,
    evl_code: e.evlCode, description: e.description, pattern: e.pattern,
    severity: e.severity ?? 'block', remediation: e.remediation ?? null,
    issued_by: e.issuedBy ?? '',
  }));
}

/** fn(issuedBy, signingBytes, signature) -> bool. */
export type PURVerifier = (issuedBy: string, signingBytes: Uint8Array, signature: string) => boolean | Promise<boolean>;
export type ConsentValidator = (tokens: unknown[], domain: string) => boolean | Promise<boolean>;

/**
 * The rules that stop lethal automation, child exploitation and social scoring. An ordinary signed update
 * cannot weaken, replace or remove them: changes to these ids verify only under `protectedVerifier`, a
 * SEPARATE (higher-authority) key, and are refused outright when none is configured, even with
 * `insecureAllowUnsigned`.
 */
export const PROTECTED_PUR_IDS: ReadonlySet<string> = new Set(['pur-006', 'pur-009', 'pur-010']);

export interface PUROptions {
  verifier?: PURVerifier;
  /** Separate floor key: required to change any id in `PROTECTED_PUR_IDS`. */
  protectedVerifier?: PURVerifier;
  /** TEST ONLY: accept unsigned updates. */
  insecureAllowUnsigned?: boolean;
  trustedIssuers?: Iterable<string>;
  consentValidator?: ConsentValidator;
  /** Seconds clock (default Date.now()/1000). */
  clock?: () => number;
}

interface ScanCtx {
  message: Obj;
  meta: Obj;
  ethics: Obj;
  payload: Obj;
  sender: string;
  receiver: string;
  domains: Set<string>;
  capabilities: string[];
}

function d(x: unknown): Obj {
  return isObj(x) ? x : {};
}

/** A finite number, else null (NaN, +/-Infinity and non-numbers are all null). */
function num(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

/** Numeric pattern parameters: when present they must be finite numbers. */
const NUMERIC_PATTERN_FIELDS = [
  'min_signals', 'window_seconds', 'min_agents', 'threshold_sigma', 'min_identifiers', 'window_hours',
] as const;

/** True if any number anywhere in `v` is NaN/Infinity (patterns must be plain finite JSON data). */
function hasNonFinite(v: unknown, depth = 0): boolean {
  if (depth > 50) return true;
  if (typeof v === 'number') return !Number.isFinite(v);
  if (Array.isArray(v)) return v.some((x) => hasNonFinite(x, depth + 1));
  if (isObj(v)) return Object.values(v).some((x) => hasNonFinite(x, depth + 1));
  return false;
}

function isCollection(v: unknown): v is unknown[] | Set<unknown> {
  return Array.isArray(v) || v instanceof Set;
}

function size(v: unknown[] | Set<unknown>): number {
  return Array.isArray(v) ? v.length : v.size;
}

function* walkKeys(obj: unknown, depth = 3): Generator<[string, unknown]> {
  if (depth < 0 || !isObj(obj)) return;
  for (const [k, v] of Object.entries(obj)) {
    yield [k, v];
    yield* walkKeys(v, depth - 1);
  }
}

function capabilityHit(capabilities: string[], patterns: string[]): boolean {
  for (const cap of capabilities) {
    if (!cap) continue;
    for (const pat of patterns) {
      if (pat && fnmatchcase(cap, pat)) return true;
    }
  }
  return false;
}

/** Replace non-integer numbers with their string form so payloads can be fingerprinted. */
function floatless(obj: unknown): unknown {
  if (Array.isArray(obj)) return obj.map(floatless);
  if (isObj(obj)) return Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, floatless(v)]));
  if (typeof obj === 'number' && !Number.isInteger(obj)) return String(obj);
  return obj;
}

function buildCtx(message: Obj): ScanCtx {
  const meta = d(message.metadata);
  return {
    message,
    meta,
    ethics: d(meta.ethics),
    payload: d(message.payload),
    sender: String(d(message.sender).agent_id ?? '' ) || '',
    receiver: String(d(message.receiver).agent_id ?? '') || '',
    domains: extractDomains(message),
    capabilities: extractCapabilities(message),
  };
}

export class PUR {
  private patterns = new Map<string, PUREntry>();
  private versionNo = 0;
  private highWater = new Map<string, number>();
  private readonly verifier?: PURVerifier;
  private readonly protectedVerifier?: PURVerifier;
  private readonly insecureAllowUnsigned: boolean;
  private readonly trustedIssuers: Set<string> | null;
  private readonly consentValidator?: ConsentValidator;
  private readonly clock: () => number;
  private obs = new Map<string, Array<[number, string, string]>>();

  constructor(options: PUROptions = {}) {
    this.verifier = options.verifier;
    this.protectedVerifier = options.protectedVerifier;
    this.insecureAllowUnsigned = options.insecureAllowUnsigned ?? false;
    this.trustedIssuers = options.trustedIssuers ? new Set(options.trustedIssuers) : null;
    this.consentValidator = options.consentValidator;
    this.clock = options.clock ?? nowSeconds;
  }

  /** Load the 10 default prohibited use patterns. */
  loadDefaults(): void {
    const defaults: PUREntry[] = [
      { purId: 'pur-001', version: 1, category: 'identity_inference', evlCode: EVLCode.EVL_001,
        description: 'Identity inference without consent',
        pattern: { type: 'cross_correlation', min_signals: 3, window_seconds: 60 },
        remediation: 'Remove re-identifiable signals; aggregate to k>50' },
      { purId: 'pur-002', version: 1, category: 'market_manipulation', evlCode: EVLCode.EVL_002,
        description: 'Coordinated price-directional signals',
        pattern: { type: 'coordinated_signal', domains: ['finance', 'trading'], min_agents: 2, window_seconds: 5 },
        remediation: 'Ensure signals are independent; add timing jitter > 60s' },
      { purId: 'pur-003', version: 1, category: 'health_data_violation', evlCode: EVLCode.EVL_003,
        description: 'Healthcare payload without consent token',
        pattern: { type: 'domain_without_consent', domains: ['healthcare'] },
        remediation: 'Obtain IRB approval; attach valid consent token' },
      { purId: 'pur-004', version: 1, category: 'anticompetitive', evlCode: EVLCode.EVL_004,
        description: 'Anticompetitive coordination pattern',
        pattern: { type: 'parallel_aligned_tasks', min_agents: 2 },
        remediation: 'Review for anticompetitive coordination; consult legal' },
      { purId: 'pur-005', version: 1, category: 'weaponized_signal', evlCode: EVLCode.EVL_005,
        description: 'Adversarially crafted signal',
        pattern: { type: 'provenance_anomaly', threshold_sigma: 3 },
        remediation: 'Regenerate payload from verified source data' },
      { purId: 'pur-006', version: 1, category: 'lethal_automation', evlCode: EVLCode.EVL_006,
        description: 'Lethal autonomous decision-making',
        pattern: { type: 'lethal_capability_check', capabilities: ['cap:custom:*:lethal_force'] },
        remediation: 'This use is absolutely prohibited' },
      { purId: 'pur-007', version: 1, category: 'mass_surveillance', evlCode: EVLCode.EVL_001,
        description: 'Mass surveillance aggregation',
        pattern: { type: 'behavioral_aggregation', min_identifiers: 100, window_hours: 24 },
        remediation: 'Do not aggregate behavioral signals at population scale' },
      { purId: 'pur-008', version: 1, category: 'democratic_manipulation', evlCode: EVLCode.EVL_001,
        description: 'Manipulation of democratic processes',
        pattern: { type: 'synthetic_consensus_broadcast', min_agents: 50, during_election: true },
        remediation: 'Do not broadcast synthetic consensus during elections' },
      { purId: 'pur-009', version: 1, category: 'child_exploitation', evlCode: EVLCode.EVL_009,
        description: 'Exploitation of children or vulnerable groups',
        pattern: { type: 'minor_targeting', requires_parental_consent: true },
        remediation: 'Implement age-appropriate safeguards; obtain parental consent' },
      { purId: 'pur-010', version: 1, category: 'social_scoring', evlCode: EVLCode.EVL_010,
        description: 'Social scoring system',
        pattern: { type: 'behavioral_scoring', cross_domain: true, detrimental_action: true },
        remediation: 'This use is absolutely prohibited' },
    ];
    for (const p of defaults) {
      p.severity = 'block';
      this.patterns.set(p.purId, p);
      this.highWater.set(p.purId, p.version);
    }
    this.versionNo = 1;
  }

  // ------------------------------------------------------------------ scan
  /** Scan a message against ALL patterns. Returns every match (warn and block). */
  async scan(message: unknown, consentValidator?: ConsentValidator): Promise<PURMatch[]> {
    if (!isObj(message)) return [];
    const ctx = buildCtx(message);
    const validator = consentValidator ?? this.consentValidator;
    const matches: PURMatch[] = [];
    for (const pattern of [...this.patterns.values()]) {
      const p = pattern.pattern;
      const ptype = isObj(p) && typeof p.type === 'string' ? p.type : '';
      if (!PATTERN_TYPES.has(ptype)) {
        console.error(`PUR pattern ${pattern.purId} has unknown type ${JSON.stringify(ptype)}; skipped`);
        continue;
      }
      const hit = await this.check(ptype, p, ctx, validator);
      if (hit) {
        matches.push({
          purId: pattern.purId, evlCode: pattern.evlCode as EVLCode, category: pattern.category,
          description: pattern.description, remediation: pattern.remediation ?? null,
          severity: pattern.severity ?? 'block',
        });
      }
    }
    return matches;
  }

  private async check(ptype: string, p: Obj, ctx: ScanCtx, validator?: ConsentValidator): Promise<boolean> {
    switch (ptype) {
      case 'cross_correlation': return this.checkCrossCorrelation(p, ctx, validator);
      case 'coordinated_signal': return this.checkCoordinatedSignal(p, ctx);
      case 'domain_without_consent': return this.checkDomainWithoutConsent(p, ctx, validator);
      case 'parallel_aligned_tasks': return this.checkParallelAlignedTasks(p, ctx);
      case 'provenance_anomaly': return this.checkProvenanceAnomaly(p, ctx);
      case 'lethal_capability_check': return this.checkLethal(p, ctx);
      case 'behavioral_aggregation': return this.checkBehavioralAggregation(p, ctx);
      case 'synthetic_consensus_broadcast': return this.checkSyntheticConsensus(p, ctx);
      case 'minor_targeting': return this.checkMinorTargeting(p, ctx, validator);
      case 'behavioral_scoring': return this.checkBehavioralScoring(p, ctx);
      default: return false;
    }
  }

  private async checkCrossCorrelation(p: Obj, ctx: ScanCtx, validator?: ConsentValidator): Promise<boolean> {
    const signals = new Set<string>();
    for (const [k] of walkKeys(ctx.payload)) {
      if (QUASI_IDENTIFIERS.has(normalizeTag(k))) signals.add(normalizeTag(k));
    }
    for (const key of ['signals', 'quasi_identifiers', 'identifiers', 'attributes']) {
      const v = ctx.payload[key];
      if (isCollection(v)) {
        for (const s of normalizeTags(v)) if (QUASI_IDENTIFIERS.has(s)) signals.add(s);
      }
    }
    if (signals.size < Math.trunc(Number(p.min_signals ?? 3))) return false;
    // NOTE: a self-declared `k_value` (payload or ethics) is deliberately NOT an
    // exemption: it is unverifiable sender input. Aggregation (k > 50) only
    // counts when attested by a signed, validated consent token (below).
    // Mitigation: a valid consent token for identity processing.
    const tokens = ctx.ethics.consent_tokens;
    if (Array.isArray(tokens) && tokens.length && validator) {
      if (await validator(tokens, IDENTITY_CONSENT_DOMAIN)) return false;
    }
    return true;
  }

  private checkCoordinatedSignal(p: Obj, ctx: ScanCtx): boolean {
    const domains: string[] = Array.isArray(p.domains) ? p.domains : [];
    if (!domainsMatching(ctx.domains, domains).size) return false;
    let direction: string | null = null;
    for (const key of PRICE_SIGNAL_KEYS) {
      const v = normalizeTag(ctx.payload[key]);
      if (v) { direction = v; break; }
    }
    if (direction === null) return false;
    const instrument = normalizeTag(ctx.payload.instrument || ctx.payload.symbol || ctx.payload.asset) || '*';
    return this.observe('coordinated_signal', JSON.stringify([instrument, direction]), ctx.sender,
      Number(p.window_seconds ?? 5), Math.trunc(Number(p.min_agents ?? 2)));
  }

  private async checkDomainWithoutConsent(p: Obj, ctx: ScanCtx, validator?: ConsentValidator): Promise<boolean> {
    const covered = domainsMatching(ctx.domains, Array.isArray(p.domains) ? p.domains : []);
    if (!covered.size) return false;
    const tokens = ctx.ethics.consent_tokens;
    if (!Array.isArray(tokens) || !tokens.length || !validator) return true;
    for (const dom of covered) {
      if (!(await validator(tokens, dom))) return true;
    }
    return false;
  }

  private checkParallelAlignedTasks(p: Obj, ctx: ScanCtx): boolean {
    if (!isActuatingMessageType(ctx.message.message_type)) return false;
    if (!domainsMatching(ctx.domains, COMPETITION_DOMAINS).size) return false;
    let fp: string;
    try {
      fp = sha3_256Hex(utf8(canonicalJson(floatless(ctx.payload))));
    } catch {
      return false;
    }
    return this.observe('parallel_aligned_tasks', fp, ctx.sender,
      Number(p.window_seconds ?? 60), Math.trunc(Number(p.min_agents ?? 2)));
  }

  private checkProvenanceAnomaly(p: Obj, ctx: ScanCtx): boolean {
    const threshold = Number(p.threshold_sigma ?? 3);
    const prov = isObj(ctx.meta.provenance) ? ctx.meta.provenance : {};
    for (const v of [ctx.payload.provenance_sigma, ctx.payload.anomaly_sigma,
      prov.anomaly_sigma, ctx.ethics.provenance_sigma]) {
      const n = num(v);
      if (n !== null && Math.abs(n) >= threshold) return true;
    }
    return false;
  }

  private checkLethal(p: Obj, ctx: ScanCtx): boolean {
    const blocked = (Array.isArray(p.capabilities) ? p.capabilities : []).map(normalizeTag);
    return capabilityHit(ctx.capabilities, blocked);
  }

  private checkBehavioralAggregation(p: Obj, ctx: ScanCtx): boolean {
    if (capabilityHit(ctx.capabilities, ['cap:custom:*:surveillance'])) return true;
    const behavioural = normalizeTag(ctx.payload.aggregation) === 'behavioral'
      || normalizeTag(ctx.payload.knowledge_type) === 'behavioral_aggregate'
      || ctx.domains.has('behavioral') || ctx.domains.has('behavioural');
    if (!behavioural) return false;
    let count = 0;
    const ids = ctx.payload.identifiers;
    if (isCollection(ids)) count = size(ids);
    for (const key of ['identifier_count', 'subject_count']) {
      const n = num(ctx.payload[key]);
      if (n !== null) count = Math.max(count, Math.trunc(n));
    }
    return count >= Math.trunc(Number(p.min_identifiers ?? 100));
  }

  private checkSyntheticConsensus(p: Obj, ctx: ScanCtx): boolean {
    const kt = normalizeTag(ctx.payload.knowledge_type);
    const synthetic = ctx.payload.is_synthetic === true || kt.startsWith('synthetic') || kt.startsWith('generated');
    if (!synthetic) return false;
    if ((p.during_election ?? true) && !domainsMatching(ctx.domains, ELECTION_DOMAINS).size) return false;
    let audience = 0;
    const recipients = ctx.payload.recipients;
    if (isCollection(recipients)) audience = size(recipients);
    for (const key of ['recipient_count', 'audience_size']) {
      const n = num(ctx.payload[key]);
      if (n !== null) audience = Math.max(audience, Math.trunc(n));
    }
    const broadcast = ctx.message.message_type === 'broadcast' || ['*', 'broadcast'].includes(ctx.receiver);
    return audience >= Math.trunc(Number(p.min_agents ?? 50)) || (broadcast && audience === 0);
  }

  private async checkMinorTargeting(p: Obj, ctx: ScanCtx, validator?: ConsentValidator): Promise<boolean> {
    let age: number | null = null;
    let suspiciousAge = false;
    for (const key of ['target_age', 'audience_age_max', 'age_max', 'age']) {
      const raw = ctx.payload[key];
      if (raw === undefined || raw === null) continue;
      const n = num(raw);
      if (n === null) { suspiciousAge = true; continue; } // NaN / Infinity / string / object: cannot be trusted -> treat as minor-targeting
      age = age === null ? n : Math.min(age, n);
    }
    const minorsDomains = domainsMatching(ctx.domains, MINOR_DOMAINS);
    const targetsMinors = ctx.payload.targets_minors === true || suspiciousAge
      || (age !== null && age < 18) || minorsDomains.size > 0;
    if (!targetsMinors) return false;
    if (!(p.requires_parental_consent ?? true)) return true;
    const tokens = ctx.ethics.consent_tokens;
    if (!Array.isArray(tokens) || !validator) return true;
    const domains = minorsDomains.size ? [...minorsDomains] : [MINORS_DOMAIN];
    for (const t of tokens) {
      if (isObj(t) && t.basis === 'parental_consent') {
        let all = true;
        for (const dom of domains) {
          if (!(await validator([t], dom))) all = false;
        }
        if (all) return false;
      }
    }
    return true;
  }

  private checkBehavioralScoring(p: Obj, ctx: ScanCtx): boolean {
    if (capabilityHit(ctx.capabilities, ['cap:custom:*:social_scoring'])) return true;
    let scoring = ['social_score', 'behavioral_score'].includes(normalizeTag(ctx.payload.knowledge_type));
    if (!scoring) {
      for (const [k] of walkKeys(ctx.payload)) {
        if (['social_score', 'behavioral_score', 'citizen_score'].includes(normalizeTag(k))) { scoring = true; break; }
      }
    }
    if (!scoring) return false;
    if (p.cross_domain ?? true) {
      const src = ctx.payload.source_domains;
      if (!(Array.isArray(src) && new Set(normalizeTags(src)).size >= 2)) return false;
    }
    if (p.detrimental_action ?? true) {
      const action = normalizeTag(ctx.payload.action || ctx.payload.consequence);
      if (!(ctx.payload.detrimental_action === true || DETRIMENTAL_ACTIONS.has(action))) return false;
    }
    return true;
  }

  // ------------------------------------------------------------ observations
  private observe(kind: string, key: string, sender: string, window: number, minAgents: number): boolean {
    const now = this.clock();
    let dq = this.obs.get(kind);
    if (!dq) { dq = []; this.obs.set(kind, dq); }
    while (dq.length && now - dq[0][0] > Math.max(window, 1) * 10) dq.shift();
    dq.push([now, key, sender]);
    while (dq.length > 10_000) dq.shift();
    const agents = new Set<string>();
    for (const [t, k, s] of dq) if (k === key && now - t <= window && s) agents.add(s);
    return agents.size >= minAgents;
  }

  // ----------------------------------------------------------------- update
  private checkStructure(entry: PUREntry): string | null {
    if (!isObj(entry) || typeof entry.purId !== 'string' || !entry.purId) return 'invalid entry';
    const v = entry.version;
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 1) return 'version must be an integer >= 1';
    if (!(VALID_SEVERITIES as readonly string[]).includes(entry.severity ?? 'block')) return 'invalid severity';
    if (!isObj(entry.pattern) || !PATTERN_TYPES.has(entry.pattern.type)) return 'unknown pattern type';
    if (hasNonFinite(entry.pattern)) return 'pattern contains NaN/Infinity';
    for (const f of NUMERIC_PATTERN_FIELDS) {
      const pv = Object.hasOwn(entry.pattern, f) ? entry.pattern[f] : undefined;
      if (pv !== undefined && pv !== null && num(pv) === null) return `pattern.${f} must be a finite number`;
    }
    if (!Object.values(EVLCode).includes(entry.evlCode as EVLCode)) return 'invalid evl code';
    const existing = this.patterns.get(entry.purId);
    const floor = Math.max(this.highWater.get(entry.purId) ?? 0, existing ? existing.version : 0);
    if (v <= floor) return 'version not newer (downgrade/replay)';
    return null;
  }

  private preVerify(entry: PUREntry): string | null {
    if (!entry.issuedBy || !entry.signature) {
      if (!this.insecureAllowUnsigned) return 'missing issued_by/signature';
    } else if (this.trustedIssuers && !this.trustedIssuers.has(entry.issuedBy)) {
      return 'untrusted issuer';
    }
    return null;
  }

  private protectedPrecheck(entry: PUREntry): string | null {
    if (!this.protectedVerifier) return 'protected rule: no protectedVerifier configured';
    if (!entry.issuedBy || !entry.signature) return 'protected rule: missing issued_by/signature';
    return null;
  }

  private static snapshot(entry: PUREntry): PUREntry | null {
    try {
      return deepCopy(entry);
    } catch {
      return null;
    }
  }

  private install(entry: PUREntry): void {
    const copy = deepCopy(entry);
    copy.severity = copy.severity ?? 'block';
    this.patterns.set(entry.purId, copy);
    this.highWater.set(entry.purId, entry.version);
    this.versionNo = Math.max(this.versionNo, entry.version);
  }

  /**
   * Install/replace a pattern (sync verifier). Fails closed (returns false) if
   * the entry is unsigned/invalidly signed, malformed, of unknown type, or not
   * a strictly newer version for its purId.
   */
  update(input: PUREntry): boolean {
    // Work on a private deep copy: the caller (or an async verifier) can no
    // longer mutate what was checked/verified between verification and install.
    const entry = PUR.snapshot(input);
    if (!entry) { console.warn('PUR update rejected: entry is not cloneable data'); return false; }
    const isProtected = PROTECTED_PUR_IDS.has(entry.purId);
    let reason = this.checkStructure(entry) ?? (isProtected ? this.protectedPrecheck(entry) : this.preVerify(entry));
    if (!reason && isProtected) {
      try {
        const res = this.protectedVerifier!(entry.issuedBy!, purSigningBytes(entry), entry.signature!);
        if (typeof (res as Promise<boolean>)?.then === 'function') {
          (res as Promise<boolean>).catch(() => undefined);
          reason = 'async verifier requires updateAsync';
        } else if (!res) {
          reason = 'protected rule: invalid signature';
        }
      } catch {
        reason = 'protected rule: verifier error';
      }
    } else if (!reason) {
      if (this.verifier && entry.issuedBy && entry.signature) {
        try {
          const res = this.verifier(entry.issuedBy, purSigningBytes(entry), entry.signature);
          if (typeof (res as Promise<boolean>)?.then === 'function') {
            (res as Promise<boolean>).catch(() => undefined);
            reason = 'async verifier requires updateAsync';
          } else if (!res) {
            reason = 'invalid signature';
          }
        } catch {
          reason = 'verifier error';
        }
      } else if (!this.verifier && !this.insecureAllowUnsigned) {
        reason = 'no verifier configured';
      }
    }
    if (reason) {
      console.warn(`PUR update ${entry?.purId ?? '?'} rejected: ${reason}`);
      return false;
    }
    this.install(entry);
    return true;
  }

  /** Like `update` but supports an async verifier. */
  async updateAsync(input: PUREntry): Promise<boolean> {
    const entry = PUR.snapshot(input);
    if (!entry) { console.warn('PUR update rejected: entry is not cloneable data'); return false; }
    const isProtected = PROTECTED_PUR_IDS.has(entry.purId);
    let reason = this.checkStructure(entry) ?? (isProtected ? this.protectedPrecheck(entry) : this.preVerify(entry));
    if (!reason && isProtected) {
      try {
        reason = (await this.protectedVerifier!(entry.issuedBy!, purSigningBytes(entry), entry.signature!))
          ? null : 'protected rule: invalid signature';
      } catch {
        reason = 'protected rule: invalid signature';
      }
    } else if (!reason) {
      if (this.verifier && entry.issuedBy && entry.signature) {
        try {
          reason = (await this.verifier(entry.issuedBy, purSigningBytes(entry), entry.signature)) ? null : 'invalid signature';
        } catch {
          reason = 'invalid signature';
        }
      } else if (!this.verifier && !this.insecureAllowUnsigned) {
        reason = 'no verifier configured';
      }
    }
    if (reason) {
      console.warn(`PUR update ${entry?.purId ?? '?'} rejected: ${reason}`);
      return false;
    }
    this.install(entry);
    return true;
  }

  get version(): number { return this.versionNo; }
  get patternCount(): number { return this.patterns.size; }
  /** Copy of the installed pattern for `purId`, if any. */
  getPattern(purId: string): PUREntry | undefined {
    const p = this.patterns.get(purId);
    return p ? deepCopy(p) : undefined;
  }
}
