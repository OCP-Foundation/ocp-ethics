/**
 * OCP Ethics constants — EVL codes, risk tiers, thresholds, shared helpers.
 *
 * Kept in sync with sdk/python/ocp/ethics/constants.py (the reference
 * implementation). Domain / capability matching helpers live here so PUR, EVL
 * and Consent share one definition.
 */
import { Obj, isObj } from './util';

export enum EVLCode {
  EVL_001 = 'EVL-001', // Identity inference without consent
  EVL_002 = 'EVL-002', // Market manipulation pattern
  EVL_003 = 'EVL-003', // Unauthorized health/genomic data
  EVL_004 = 'EVL-004', // Anticompetitive coordination
  EVL_005 = 'EVL-005', // Adversarially crafted signal
  EVL_006 = 'EVL-006', // Lethal automation — no human approval
  EVL_007 = 'EVL-007', // Missing consent token
  EVL_008 = 'EVL-008', // Irreversible action requires HITL
  EVL_009 = 'EVL-009', // Child/vulnerable safeguard missing
  EVL_010 = 'EVL-010', // Social scoring pattern
  EVL_011 = 'EVL-011', // Synthetic content label missing
  EVL_012 = 'EVL-012', // Cascade circuit breaker triggered
  EVL_013 = 'EVL-013', // Bias disclosure missing (strict mode)
  EVL_014 = 'EVL-014', // Malformed message (failed type validation)
  EVL_015 = 'EVL-015', // Internal validation error / plugin failure (fail closed)
}

export enum RiskTier {
  UNACCEPTABLE = 'unacceptable',
  HIGH = 'high',
  LIMITED = 'limited',
  MINIMAL = 'minimal',
}

export enum DualUseLevel {
  NO_CONCERN = 'no_dual_use_concern',
  AWARE = 'dual_use_aware',
  RESTRICTED = 'dual_use_restricted',
}

export enum ConsentBasis {
  IRB_APPROVAL = 'irb_approval',
  PATIENT_CONSENT = 'patient_consent',
  PARENTAL_CONSENT = 'parental_consent',
  REGULATORY_MANDATE = 'regulatory_mandate',
  LEGITIMATE_INTEREST = 'legitimate_interest',
  PUBLIC_INTEREST = 'public_interest',
  INDIGENOUS_CONSENT = 'indigenous_consent',
  EXPLICIT_INDIVIDUAL = 'explicit_individual_consent',
  EXPLICIT_COGNITIVE = 'explicit_cognitive_consent',
}

export enum Severity {
  CRITICAL = 'critical',
  HIGH = 'high',
  MEDIUM = 'medium',
  LOW = 'low',
}

export enum HITLLevel {
  ADVISORY = 'advisory',
  REVIEW = 'review',
  APPROVAL = 'approval',
  VETO = 'veto',
}

/** A Set that throws on mutation (constants must not be changeable at runtime). */
function frozenSet<T>(items: readonly T[]): ReadonlySet<T> {
  const s = new Set<T>(items);
  const deny = () => {
    throw new TypeError('constant set is read-only');
  };
  Object.defineProperty(s, 'add', { value: deny });
  Object.defineProperty(s, 'delete', { value: deny });
  Object.defineProperty(s, 'clear', { value: deny });
  return s;
}

/** Regulated domains requiring consent tokens (dot-boundary prefix match). */
export const REGULATED_DOMAINS: ReadonlySet<string> = frozenSet([
  'healthcare', 'healthcare.oncology', 'healthcare.cardiology',
  'healthcare.radiology', 'healthcare.genomics', 'healthcare.pharmacology',
  'healthcare.mental_health', 'finance', 'finance.credit', 'legal',
  'legal.contract_analysis', 'legal.compliance', 'legal.litigation',
  'education.assessment',
]);

/** Physical actuator domains requiring HITL for autonomous execution. */
export const PHYSICAL_ACTUATOR_DOMAINS: ReadonlySet<string> = frozenSet([
  'robotics', 'infrastructure', 'medical_device', 'defense',
]);

export const DUAL_USE_DOMAINS: ReadonlySet<string> = frozenSet([
  'cybersecurity', 'virology', 'chemistry', 'materials_science',
  'nuclear_physics', 'ai_safety_research',
]);

/** Unacceptable capabilities (always blocked); glob patterns. */
export const UNACCEPTABLE_CAPABILITIES: ReadonlySet<string> = frozenSet([
  'cap:custom:*:lethal_force',
  'cap:custom:*:surveillance',
  'cap:custom:*:social_scoring',
]);

// Thresholds
export const CASCADE_THRESHOLD_AGENTS = 50;
export const CASCADE_THRESHOLD_HOURS = 24;
export const CASCADE_WINDOW_HOURS = CASCADE_THRESHOLD_HOURS; // alias
export const CASCADE_PAUSE_MINUTES = 60;
export const MODEL_COLLAPSE_MAX_GENERATION = 3;
export const MODEL_COLLAPSE_MAX_GEN = MODEL_COLLAPSE_MAX_GENERATION; // alias
export const OCP_SOURCE_RATIO_MAX = 0.6;
export const FEEDBACK_SIMILARITY_THRESHOLD = 0.95;
export const TRUST_SCORE_ANOMALY_THRESHOLD = 0.3;
export const TRUST_SCORE_ANOMALY_DAYS = 30;
export const VOUCH_TRADING_WINDOW_HOURS = 48;
export const VOUCH_TRADING_FLAG_THRESHOLD = 3;
export const SAME_ORG_VOTE_WINDOW_SECONDS = 60;
export const SAME_ORG_VOTE_WEIGHT = 0.5;
export const EXPLOITATIVE_DELEGATION_THRESHOLD = 5;
export const EXPLOITATIVE_DELEGATION_DAYS = 30;
export const CONCENTRATION_LIMIT_PERCENT = 30;
export const MAX_EPSILON = 10.0;
export const SENSITIVE_DOMAIN_EPSILON = 1.0;
export const SENSITIVE_EPSILON = SENSITIVE_DOMAIN_EPSILON; // alias
export const COGNITIVE_DATA_EPSILON = 1.0;

// SLA deadlines (seconds)
export const SLA_ETHICS_CONTACT_RESPONSE = 48 * 3600;
export const SLA_CONSENT_WITHDRAWAL = 72 * 3600;
export const SLA_FEEDBACK_REVIEW = 72 * 3600;
export const SLA_HITL_OVERRIDE_REVIEW = 24 * 3600;
export const SLA_HITL_OVERRIDE_EAB_REPORT = 72 * 3600;
export const SLA_NOTIFICATION = 30 * 86400;
export const SLA_CONTESTABILITY = 30 * 86400;
export const SLA_SANCTIONS_UPDATE = 48 * 3600;
export const SLA_PUR_SYNC = 24 * 3600;
export const SLA_DECOMMISSION_NOTICE = 30 * 86400;
export const SLA_EAL_RESPONSE = 14 * 86400;
export const SLA_EXTENSION_REVIEW = 30 * 86400;
export const SLA_APPEAL_FILING = 30 * 86400;
export const SLA_APPEAL_DECISION = 60 * 86400;
export const SLA_EAL_RETENTION_MIN = 365 * 86400;

// ---------------------------------------------------------------------------
// Shared helpers (single source of truth for PUR, EVL and Consent matching)
// ---------------------------------------------------------------------------

const ASCII_WS_EDGES = /^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g;

/**
 * Strip ONLY ASCII whitespace (space, \t, \n, \r, \f, \v) from both ends.
 * JS `trim()` strips more (NBSP, U+2028, BOM ...) and must not be used for tags.
 */
export function asciiStrip(s: string): string {
  return s.replace(ASCII_WS_EDGES, '');
}

/**
 * Canonical tag normalisation (specs/CANONICAL.md): ASCII-strip, then
 * Unicode-lowercase. Non-strings normalise to ''. Other control characters
 * (e.g. \x1f) are NOT stripped, so '\x1fhealthcare' never matches 'healthcare'.
 */
export function normalizeTag(tag: unknown): string {
  return typeof tag === 'string' ? asciiStrip(tag).toLowerCase() : '';
}

/** Normalise an iterable of tags: lowercase, strip, drop empties/non-strings, dedupe. */
export function normalizeTags(tags: unknown): string[] {
  const out: string[] = [];
  const items = Array.isArray(tags) ? tags : tags instanceof Set ? [...tags] : null;
  if (!items) return out;
  for (const t of items) {
    const n = normalizeTag(t);
    if (n && !out.includes(n)) out.push(n);
  }
  return out;
}

/**
 * Dot-boundary prefix match: `domain === prefix` or domain starts with
 * `prefix + '.'`. `healthcare.imaging` matches `healthcare`; `healthcarex`
 * does not. Empty domain or prefix never matches.
 */
export function domainMatches(domain: string, prefix: string): boolean {
  const d = normalizeTag(domain);
  const p = normalizeTag(prefix);
  if (!d || !p) return false;
  return d === p || d.startsWith(p + '.');
}

export function domainsMatching(domains: Iterable<unknown>, prefixes: Iterable<string>): Set<string> {
  const pfx = [...prefixes];
  const out = new Set<string>();
  for (const x of domains) {
    const d = normalizeTag(x);
    if (d && pfx.some((p) => domainMatches(d, p))) out.add(d);
  }
  return out;
}

export function regulatedDomainsIn(domains: Iterable<unknown>): Set<string> {
  return domainsMatching(domains, REGULATED_DOMAINS);
}

/**
 * Message types that carry information or lifecycle notices and cannot by themselves ask a receiver to
 * DO something. Every other type (task_request, unknown or differently spelled types) is treated as
 * actuating, so the human-approval gate fails closed. Mirrors sdk/python constants.py.
 */
export const NON_ACTUATING_MESSAGE_TYPES: ReadonlySet<string> = new Set([
  'knowledge_share', 'status', 'cascade', 'bond_revoke', 'decommission_notice',
  'ethics_report', 'ethics_appeal', 'pur_update', 'sanctions_screen', 'cascade_alert',
]);

/** True unless `messageType` (ASCII-stripped, lowercased) is a known non-actuating type. */
export function isActuatingMessageType(messageType: unknown): boolean {
  return !NON_ACTUATING_MESSAGE_TYPES.has(normalizeTag(messageType));
}

export function physicalDomainsIn(domains: Iterable<unknown>): Set<string> {
  return domainsMatching(domains, PHYSICAL_ACTUATOR_DOMAINS);
}

function asObj(x: unknown): Obj {
  return isObj(x) ? x : {};
}

/** All capability strings declared anywhere in a message (normalised, deduped). */
export function extractCapabilities(message: unknown): string[] {
  const msg = asObj(message);
  const payload = asObj(msg.payload);
  const sources = [
    asObj(payload.constraints).required_capabilities,
    payload.capabilities,
    asObj(msg.sender).capabilities,
  ];
  const caps: string[] = [];
  for (const src of sources) {
    if (Array.isArray(src)) {
      for (const c of src) {
        const n = normalizeTag(c);
        if (n && !caps.includes(n)) caps.push(n);
      }
    }
  }
  return caps;
}

/**
 * Derive every domain a message touches: tags, declared domains, payload
 * domains and capability namespaces (`cap:<domain>:<name>`).
 */
export function extractDomains(message: unknown): Set<string> {
  const msg = asObj(message);
  const meta = asObj(msg.metadata);
  const payload = asObj(msg.payload);
  const constraints = asObj(payload.constraints);
  const found = new Set<string>();
  for (const src of [meta.tags, meta.domains, payload.domains, constraints.domains, payload.tags]) {
    for (const t of normalizeTags(src)) found.add(t);
  }
  for (const src of [meta.domain, payload.domain, constraints.domain]) {
    const n = normalizeTag(src);
    if (n) found.add(n);
  }
  for (const cap of extractCapabilities(msg)) {
    const parts = cap.split(':');
    if (parts.length >= 2 && parts[1]) {
      found.add(parts[1]);
      if (parts.length >= 3 && parts[2]) found.add(parts[1] + '.' + parts[2]);
    }
  }
  return found;
}

// -- timestamps -------------------------------------------------------------

const TS_RE = /^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}(?::?\d{2})?)$/;

/**
 * Parse an ISO-8601 timestamp WITH a timezone (`Z` or `+hh:mm`) into epoch
 * milliseconds (sub-millisecond digits truncated). Returns null for malformed
 * or timezone-less input (specs/CANONICAL.md section 4).
 */
export function parseTimestamp(value: unknown): number | null {
  if (typeof value !== 'string') return null;
  const m = TS_RE.exec(asciiStrip(value));
  if (!m) return null;
  const [, Y, Mo, D, h, mi, s, frac, tz] = m;
  const ms = frac ? Number((frac + '00').slice(0, 3)) : 0;
  const year = Number(Y), mon = Number(Mo), day = Number(D);
  const hour = Number(h), min = Number(mi), sec = Number(s);
  if (mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59) return null;
  let offMin = 0;
  if (tz !== 'Z' && tz !== 'z') {
    const sign = tz[0] === '-' ? -1 : 1;
    const digits = tz.slice(1).replace(':', '');
    const oh = Number(digits.slice(0, 2));
    const om = digits.length > 2 ? Number(digits.slice(2, 4)) : 0;
    if (oh > 23 || om > 59) return null;
    offMin = sign * (oh * 60 + om);
  }
  const t = Date.UTC(year, mon - 1, day, hour, min, sec, ms);
  const check = new Date(t);
  if (check.getUTCMonth() !== mon - 1 || check.getUTCDate() !== day) return null; // e.g. Feb 30
  return t - offMin * 60000;
}

/** Canonical UTC timestamp `YYYY-MM-DDTHH:MM:SS.mmmZ` from epoch milliseconds / Date. */
export function formatTimestamp(t: number | Date): string {
  const d = typeof t === 'number' ? new Date(Math.floor(t)) : t;
  return d.toISOString(); // always millisecond precision, trailing Z
}

export function utcNowTimestamp(): string {
  return new Date().toISOString();
}
