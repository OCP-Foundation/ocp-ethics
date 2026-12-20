/**
 * Consent Token subsystem — issue, validate, revoke (TypeScript).
 * Port of sdk/python/ocp/ethics/consent.py.
 *
 * Security properties:
 *   - Fail closed: without a signature verifier no token validates (unless the
 *     manager is created with the explicit `insecureAllowUnsigned: true` test flag).
 *   - Required non-empty fields: token_id, scope, basis, issuer, issued_at,
 *     expires_at, signature.
 *   - Scope coverage is `domain === scope || domain.startsWith(scope + '.')`;
 *     an empty scope covers nothing.
 *   - Tokens may be bound to a subject and/or audience (part of the signed content).
 *   - Revocation is by token_id AND by content hash of the signed content.
 *
 * Wire format (inside messages) is snake_case like every SDK; `ConsentToken`
 * is the camelCase in-process shape. `tokenToWire` / `tokenFromWire` convert,
 * and the manager accepts either.
 */
import { ConsentBasis, asciiStrip, normalizeTag, parseTimestamp, utcNowTimestamp } from './constants';
import { canonicalJson } from './eal';
import { Obj, isObj, randomUUID, sha3_256Hex, utf8 } from './util';

const VALID_BASES: ReadonlySet<string> = new Set(Object.values(ConsentBasis));
const REQUIRED_NONEMPTY = ['token_id', 'scope', 'basis', 'issued_at', 'expires_at', 'issuer', 'signature'] as const;
const STR_FIELDS = ['token_id', 'scope', 'basis', 'reference', 'issued_at', 'expires_at', 'issuer', 'signature'] as const;
const OPT_STR_FIELDS = ['anonymization_method', 'geographic_scope', 'revocation_endpoint', 'subject', 'audience'] as const;
const CLOCK_SKEW_MS = 60_000;

export interface ConsentToken {
  tokenId: string;
  scope: string;
  basis: string;
  reference: string;
  issuedAt: string;
  expiresAt: string;
  issuer: string;
  signature: string;
  subjectCount?: number | null;
  anonymizationMethod?: string | null;
  kValue?: number | null;
  geographicScope?: string | null;
  revocable?: boolean;
  revocationEndpoint?: string | null;
  subject?: string | null;
  audience?: string | null;
}

/** snake_case wire shape. */
export type ConsentTokenWire = Obj;

// Maps (not plain objects): keys come from untrusted token input ('constructor', '__proto__' ...).
const CAMEL_TO_SNAKE: ReadonlyMap<string, string> = new Map([
  ['tokenId', 'token_id'], ['issuedAt', 'issued_at'], ['expiresAt', 'expires_at'],
  ['subjectCount', 'subject_count'], ['anonymizationMethod', 'anonymization_method'],
  ['kValue', 'k_value'], ['geographicScope', 'geographic_scope'],
  ['revocationEndpoint', 'revocation_endpoint'],
]);
const SNAKE_TO_CAMEL: ReadonlyMap<string, string> = new Map([...CAMEL_TO_SNAKE].map(([c, s]) => [s, c]));
const TOKEN_KEYS: ReadonlySet<string> = new Set([
  'tokenId', 'scope', 'basis', 'reference', 'issuedAt', 'expiresAt', 'issuer', 'signature',
  'subjectCount', 'anonymizationMethod', 'kValue', 'geographicScope', 'revocable',
  'revocationEndpoint', 'subject', 'audience',
]);

/** Null-prototype copy with snake_case keys, so an input key like '__proto__' is just data. */
function snakeKeyed(input: Obj): Obj {
  const d: Obj = Object.create(null);
  for (const k of Object.keys(input)) d[CAMEL_TO_SNAKE.get(k) ?? k] = input[k];
  return d;
}

/** Convert a camelCase (or already wire) token into the snake_case wire dict as Python's `to_dict`. */
export function tokenToWire(t: ConsentToken | ConsentTokenWire): ConsentTokenWire {
  const src = snakeKeyed(t as Obj);
  const d: Obj = {
    token_id: src.token_id, scope: src.scope, basis: src.basis,
    reference: src.reference ?? '',
    issued_at: src.issued_at, expires_at: src.expires_at, issuer: src.issuer,
    revocable: src.revocable ?? true,
    signature: src.signature ?? '',
  };
  for (const name of ['subject_count', 'k_value']) {
    if (src[name] !== undefined && src[name] !== null) d[name] = src[name];
  }
  for (const name of OPT_STR_FIELDS) {
    if (src[name]) d[name] = src[name];
  }
  return d;
}

/** Strictly parse a wire (or camelCase) token. Throws on any problem. */
export function tokenFromWire(input: unknown): ConsentToken {
  if (!isObj(input)) throw new Error('token must be an object');
  const d = snakeKeyed(input);
  for (const name of REQUIRED_NONEMPTY) {
    const v = d[name];
    if (typeof v !== 'string' || !asciiStrip(v)) throw new Error(`token field '${name}' missing or empty`);
  }
  for (const name of STR_FIELDS) {
    if (Object.hasOwn(d, name) && typeof d[name] !== 'string') throw new Error(`token field '${name}' must be a string`);
  }
  for (const name of OPT_STR_FIELDS) {
    if (d[name] !== undefined && d[name] !== null && typeof d[name] !== 'string') {
      throw new Error(`token field '${name}' must be a string`);
    }
  }
  for (const name of ['subject_count', 'k_value']) {
    const v = d[name];
    if (v !== undefined && v !== null && !(typeof v === 'number' && Number.isInteger(v))) {
      throw new Error(`token field '${name}' must be an integer`);
    }
  }
  if (Object.hasOwn(d, 'revocable') && typeof d.revocable !== 'boolean') throw new Error("token field 'revocable' must be a boolean");
  const out: Obj = {};
  for (const [k, v] of Object.entries(d)) {
    const camel = SNAKE_TO_CAMEL.get(k) ?? k;
    if (TOKEN_KEYS.has(camel)) out[camel] = v;
  }
  if (out.reference === undefined) out.reference = '';
  if (out.revocable === undefined) out.revocable = true;
  return out as unknown as ConsentToken;
}

/** Canonical bytes covered by the signature (everything but `signature`). */
export function consentSigningBytes(t: ConsentToken | ConsentTokenWire): Uint8Array {
  const d = tokenToWire(t);
  delete d.signature;
  return utf8(canonicalJson(d));
}

/** SHA3-256 of the signed content; used as the revocation key. */
export function consentContentHash(t: ConsentToken | ConsentTokenWire): string {
  return sha3_256Hex(consentSigningBytes(t));
}

/** scope covers domain iff domain === scope or domain is a dotted child. Empty never matches. */
export function tokenCoversDomain(t: Pick<ConsentToken, 'scope'>, domain: string): boolean {
  const scope = normalizeTag(t.scope);
  const dom = normalizeTag(domain);
  if (!scope || !dom) return false;
  return dom === scope || dom.startsWith(scope + '.');
}

/**
 * Audience / subject binding (same rule as Python): a token that carries an
 * audience/subject is valid ONLY if the caller supplies an equal expected
 * value; absent => rejected. A token without that binding is not constrained by
 * it. Empty strings count as "no binding" (they are not part of the signed content).
 */
function bindingMatches(tokenValue: unknown, expected: unknown): boolean {
  const tv = typeof tokenValue === 'string' && tokenValue ? tokenValue : null;
  if (tv === null) return true;
  return typeof expected === 'string' && expected !== '' && expected === tv;
}

export type ConsentVerifier = (token: ConsentToken) => boolean | Promise<boolean>;
export type RevocationChecker = (token: ConsentToken) => boolean | Promise<boolean>;

export interface ConsentManagerOptions {
  /** Verifies `token.signature` over `consentSigningBytes(token)` against `token.issuer`. */
  verifier?: ConsentVerifier;
  revocationChecker?: RevocationChecker;
  /** TEST ONLY: accept tokens without verifying signatures. */
  insecureAllowUnsigned?: boolean;
  /** Injectable clock (ms since epoch). */
  now?: () => number;
}

export interface ValidateOptions {
  subject?: string | null;
  audience?: string | null;
}

export class ConsentManager {
  private readonly verifier?: ConsentVerifier;
  private readonly revocationChecker?: RevocationChecker;
  private readonly insecureAllowUnsigned: boolean;
  private readonly now: () => number;
  private issued = new Map<string, ConsentToken>();
  private revoked = new Set<string>();
  private revokedHashes = new Set<string>();

  constructor(options: ConsentManagerOptions = {}) {
    this.verifier = options.verifier;
    this.revocationChecker = options.revocationChecker;
    this.insecureAllowUnsigned = options.insecureAllowUnsigned ?? false;
    this.now = options.now ?? (() => Date.now());
    if (!this.verifier && !this.insecureAllowUnsigned) {
      console.warn('ConsentManager has no verifier: all consent tokens will be rejected (fail closed)');
    }
  }

  get isOperational(): boolean {
    return Boolean(this.verifier) || this.insecureAllowUnsigned;
  }

  /** Issue a token. `signer` is called with the signing bytes and returns the signature. */
  issue(args: {
    scope: string; basis: string; reference?: string; expiresAt: string; issuer: string;
    signer?: (bytes: Uint8Array) => string;
    subjectCount?: number; anonymizationMethod?: string; kValue?: number;
    geographicScope?: string; revocable?: boolean; revocationEndpoint?: string;
    subject?: string; audience?: string;
  }): ConsentToken {
    if (!VALID_BASES.has(args.basis)) throw new Error(`invalid consent basis: ${JSON.stringify(args.basis)}`);
    if (!normalizeTag(args.scope)) throw new Error('scope must be non-empty');
    if (parseTimestamp(args.expiresAt) === null) throw new Error('expiresAt must be timezone-aware ISO-8601');
    const { signer, ...rest } = args;
    const token: ConsentToken = {
      tokenId: `ct-${randomUUID()}`,
      scope: rest.scope, basis: rest.basis, reference: rest.reference ?? '',
      issuedAt: utcNowTimestamp(), expiresAt: rest.expiresAt,
      issuer: rest.issuer, signature: '', revocable: rest.revocable ?? true,
    };
    for (const k of ['subjectCount', 'anonymizationMethod', 'kValue', 'geographicScope',
      'revocationEndpoint', 'subject', 'audience'] as const) {
      if (rest[k] !== undefined) (token as unknown as Obj)[k] = rest[k];
    }
    if (signer) token.signature = signer(consentSigningBytes(token));
    this.issued.set(token.tokenId, token);
    return { ...token };
  }

  /** Validate one token (wire dict or ConsentToken) for `domain`. Never throws. */
  async validateToken(t: unknown, domain: string, opts: ValidateOptions = {}): Promise<boolean> {
    try {
      const token = tokenFromWire(t);
      if (!VALID_BASES.has(token.basis)) return false;
      if (this.revoked.has(token.tokenId) || this.revokedHashes.has(consentContentHash(token))) return false;
      const now = this.now();
      const exp = parseTimestamp(token.expiresAt);
      if (exp === null || now >= exp) return false; // expired / malformed -> fail closed
      const iss = parseTimestamp(token.issuedAt);
      if (iss === null || iss - now > CLOCK_SKEW_MS) return false;
      if (!tokenCoversDomain(token, domain)) return false;
      if (!bindingMatches(token.audience, opts.audience)) return false;
      if (!bindingMatches(token.subject, opts.subject)) return false;
      if (this.verifier) {
        if (!(await this.verifier(token))) return false;
      } else if (!this.insecureAllowUnsigned) {
        return false;
      }
      if (this.revocationChecker && (await this.revocationChecker(token))) {
        this.revoked.add(token.tokenId);
        this.revokedHashes.add(consentContentHash(token));
        return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  /** True if at least one valid token covers the domain. */
  async validateForDomain(tokens: unknown, domain: string, opts: ValidateOptions = {}): Promise<boolean> {
    if (!Array.isArray(tokens) || !normalizeTag(domain)) return false;
    for (const t of tokens) {
      if (await this.validateToken(t, domain, opts)) return true;
    }
    return false;
  }

  /** Revoke by id; if issued here, its content hash is revoked too. */
  revoke(tokenId: string): void {
    this.revoked.add(tokenId);
    const issued = this.issued.get(tokenId);
    if (issued) this.revokedHashes.add(consentContentHash(issued));
  }

  /** Revoke a presented token by id and by hash of its signed content. */
  revokeToken(token: ConsentToken | ConsentTokenWire): void {
    const t = tokenFromWire(token);
    this.revoked.add(t.tokenId);
    this.revokedHashes.add(consentContentHash(t));
  }

  isRevoked(tokenId: string): boolean {
    return this.revoked.has(tokenId);
  }
}
