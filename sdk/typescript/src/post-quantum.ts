/**
 * Hybrid Ed25519 + ML-DSA signature verification (post-quantum migration).
 *
 * Node-only: uses `node:crypto` (ML-DSA needs Node >= 24 / OpenSSL >= 3.5), so it is NOT
 * re-exported from the main entry point (which stays dependency-free for browsers). Import it as
 * `@ocp/ethics/post-quantum`.
 *
 * Mirrors sdk/python/ocp/ethics/pq_signing.py and is conformance-tested against
 * sdk/test-vectors/hybrid_signature_vectors.json (Python-signed) and hybrid_signature_vectors_typescript.json
 * (TypeScript-signed). Verification uses public keys only; signing needs the secret seeds in a HybridKeyPair.
 *
 * Signature string: compact JSON of the hybrid signature (type "OcpHybridSignature2026", signature
 * fields strict unpadded base64url) or a legacy bare-hex Ed25519 signature. Fails closed: malformed input returns false and never throws.
 */
import * as nodeCrypto from 'node:crypto';
import { EAL } from './eal';
import type { EALOptions } from './eal';
import { ConsentManager, consentSigningBytes } from './consent';
import type { ConsentManagerOptions, ConsentVerifier } from './consent';

export const HYBRID_TYPE = 'OcpHybridSignature2026';
export const MAX_SIGNATURE_CHARS = 64 * 1024;

export type PQAlgorithm = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
export type MigrationPhase = 0 | 1 | 2 | 3;

/** Strict default: a valid ML-DSA signature is required and legacy Ed25519-only is rejected. */
export const DEFAULT_PHASE: MigrationPhase = 3;

const ML_DSA_KEY_TYPE: Record<PQAlgorithm, string> = {
  'ML-DSA-44': 'ml-dsa-44',
  'ML-DSA-65': 'ml-dsa-65',
  'ML-DSA-87': 'ml-dsa-87',
};
const ED25519_SIG_BYTES = 64;

export interface HybridPublicKey {
  /** Raw 32-byte Ed25519 public key. */
  classical: Uint8Array;
  /** Raw ML-DSA public key (1952 bytes for ML-DSA-65). */
  postQuantum: Uint8Array;
}

export interface HybridPolicy {
  /** Migration phase: 0 classical, 1 both required, 2 PQ required, 3 strict (BOTH halves required, legacy rejected). Default 3. */
  phase?: MigrationPhase;
  /** ML-DSA parameter set the verifier expects. Default ML-DSA-65. */
  pqAlgorithm?: PQAlgorithm;
  /** Phase 2 only: accept a classical-only signature that has NO PQ signature. Default false. */
  acceptClassicalOnly?: boolean;
  /** Accept legacy bare-hex Ed25519 signatures. Default: only while phase < 3, so never by default. */
  acceptLegacyEd25519?: boolean | null;
  /**
   * Phase 3 only, explicit opt-in: the ML-DSA half alone is enough and the Ed25519 half is not checked.
   * Default false. With it on, a break of ML-DSA alone lets forged signatures verify.
   */
  pqOnly?: boolean;
}

/** True if this Node/OpenSSL build can verify ML-DSA signatures. */
export function pqSupported(): boolean {
  try {
    nodeCrypto.generateKeyPairSync('ml-dsa-65' as never);
    return true;
  } catch {
    return false;
  }
}

/**
 * Strict unpadded base64url: rejects padding, other alphabets, whitespace and non-canonical
 * encodings (non-zero trailing bits), so each byte string has exactly one accepted encoding.
 * (Node's own 'base64url' decoder is lenient, so it is only used after the checks.)
 */
function b64uBytes(s: unknown): Buffer | null {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  const raw = Buffer.from(s, 'base64url');
  return raw.toString('base64url') === s ? raw : null;
}

function edVerify(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    if (pub.length !== 32 || sig.length !== ED25519_SIG_BYTES) return false;
    const key = nodeCrypto.createPublicKey({
      key: Buffer.from(pub), format: 'raw-public', asymmetricKeyType: 'ed25519',
    } as never);
    return nodeCrypto.verify(null, msg, key, sig);
  } catch {
    return false;
  }
}

function pqVerify(alg: PQAlgorithm, pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    if (sig.length === 0) return false;
    const key = nodeCrypto.createPublicKey({
      key: Buffer.from(pub), format: 'raw-public', asymmetricKeyType: ML_DSA_KEY_TYPE[alg],
    } as never);
    return nodeCrypto.verify(null, msg, key, sig);
  } catch {
    return false;
  }
}

interface DecodedHybrid {
  classicalAlgorithm: string;
  postQuantumAlgorithm: string;
  classicalSignature: Buffer;
  postQuantumSignature: Buffer;
}

/** Parse a hybrid signature string; null if it is not a well-formed hybrid signature. */
export function decodeHybridSignature(value: unknown): DecodedHybrid | null {
  if (typeof value !== 'string' || !value.startsWith('{') || value.length > MAX_SIGNATURE_CHARS) return null;
  let d: any;
  try {
    d = JSON.parse(value);
  } catch {
    return null;
  }
  if (d === null || typeof d !== 'object' || Array.isArray(d) || d.type !== HYBRID_TYPE) return null;
  if (typeof d.classicalAlgorithm !== 'string' || typeof d.postQuantumAlgorithm !== 'string') return null;
  // absent member = empty ("no such half"); a present non-string member (including null) is invalid
  const c = b64uBytes(d.classicalSignature === undefined ? '' : d.classicalSignature);
  const p = b64uBytes(d.postQuantumSignature === undefined ? '' : d.postQuantumSignature);
  if (c === null || p === null) return null;
  return {
    classicalAlgorithm: d.classicalAlgorithm,
    postQuantumAlgorithm: d.postQuantumAlgorithm,
    classicalSignature: c,
    postQuantumSignature: p,
  };
}

/** A legacy signature is a bare-hex 64-byte Ed25519 signature. */
export function isLegacySignature(value: unknown): boolean {
  return typeof value === 'string' && value.length === 128 && /^[0-9a-fA-F]+$/.test(value);
}

/**
 * Verify a signature string over `message` under `key` and `policy`. Never throws.
 */
export function verifyHybrid(
  message: Uint8Array, signature: string, key: HybridPublicKey, policy: HybridPolicy = {},
): boolean {
  try {
    const phase: MigrationPhase = policy.phase ?? DEFAULT_PHASE;
    const alg: PQAlgorithm = policy.pqAlgorithm ?? 'ML-DSA-65';
    const hybrid = decodeHybridSignature(signature);

    if (hybrid === null) {
      const allow = policy.acceptLegacyEd25519 ?? phase < 3;
      if (!allow || !isLegacySignature(signature)) return false;
      return edVerify(key.classical, message, Buffer.from(signature, 'hex'));
    }

    if (hybrid.postQuantumAlgorithm !== alg) return false;
    if (hybrid.classicalAlgorithm !== 'Ed25519') return false;

    const pqOk = hybrid.postQuantumSignature.length > 0
      && pqVerify(alg, key.postQuantum, message, hybrid.postQuantumSignature);
    const cOk = hybrid.classicalSignature.length > 0
      && edVerify(key.classical, message, hybrid.classicalSignature);

    if (phase >= 3) return pqOk && (cOk || policy.pqOnly === true);
    if (phase === 2) {
      if (pqOk) return true;
      return policy.acceptClassicalOnly === true && cOk && hybrid.postQuantumSignature.length === 0;
    }
    if (phase === 1) return pqOk && cOk;
    return cOk;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------
// Signing (Node >= 24). Produces the same wire format as sdk/python/ocp/ethics/pq_signing.py.
// ---------------------------------------------------------------------------------------------

/**
 * Hybrid key material. `classicalSeed` (32 bytes) and `postQuantumSeed` (32 bytes) are SECRET:
 * never log, serialise or send them. Use {@link publicKeyOf} to share only the public half.
 */
export interface HybridKeyPair extends HybridPublicKey {
  classicalSeed: Uint8Array;
  postQuantumSeed: Uint8Array;
  pqAlgorithm: PQAlgorithm;
}

const SEED_BYTES = 32;

/** The public half of a key pair (no secret material). */
export function publicKeyOf(kp: HybridPublicKey): HybridPublicKey {
  return { classical: kp.classical, postQuantum: kp.postQuantum };
}

function edPrivate(seed: Uint8Array): nodeCrypto.KeyObject {
  return nodeCrypto.createPrivateKey({
    key: Buffer.from(seed), format: 'raw-private', asymmetricKeyType: 'ed25519',
  } as never);
}

function pqPrivate(alg: PQAlgorithm, seed: Uint8Array): nodeCrypto.KeyObject {
  return nodeCrypto.createPrivateKey({
    key: Buffer.from(seed), format: 'raw-seed', asymmetricKeyType: ML_DSA_KEY_TYPE[alg],
  } as never);
}

/** Deterministically derive a hybrid key pair from two 32-byte seeds. */
export function hybridKeyPairFromSeeds(
  classicalSeed: Uint8Array, postQuantumSeed: Uint8Array, pqAlgorithm: PQAlgorithm = 'ML-DSA-65',
): HybridKeyPair {
  if (classicalSeed.length !== SEED_BYTES || postQuantumSeed.length !== SEED_BYTES) {
    throw new RangeError('hybrid seeds must be exactly 32 bytes each');
  }
  const rawPublic = (k: nodeCrypto.KeyObject): Buffer =>
    nodeCrypto.createPublicKey(k).export({ format: 'raw-public' } as never) as unknown as Buffer;
  return {
    classical: rawPublic(edPrivate(classicalSeed)),
    postQuantum: rawPublic(pqPrivate(pqAlgorithm, postQuantumSeed)),
    classicalSeed: Buffer.from(classicalSeed),
    postQuantumSeed: Buffer.from(postQuantumSeed),
    pqAlgorithm,
  };
}

/** Generate a fresh hybrid key pair from the system CSPRNG. */
export function generateHybridKeyPair(pqAlgorithm: PQAlgorithm = 'ML-DSA-65'): HybridKeyPair {
  return hybridKeyPairFromSeeds(nodeCrypto.randomBytes(SEED_BYTES), nodeCrypto.randomBytes(SEED_BYTES), pqAlgorithm);
}

export interface SignOptions {
  /** Migration phase recorded in `transitionMode` ("strict" for phase >= 3). Default 3. */
  phase?: MigrationPhase;
  /** Override the signing timestamp (ISO-8601); default now. */
  signedAt?: string;
}

/**
 * Sign `message` with both Ed25519 and ML-DSA and return the wire string (compact JSON, sorted keys,
 * strict unpadded base64url signature fields). Verifiable by Python's `hybrid_verifier`.
 */
export function signHybrid(message: Uint8Array, key: HybridKeyPair, opts: SignOptions = {}): string {
  const classical = nodeCrypto.sign(null, message, edPrivate(key.classicalSeed));
  const postQuantum = nodeCrypto.sign(null, message, pqPrivate(key.pqAlgorithm, key.postQuantumSeed));
  // Keys are inserted in sorted order so the output matches Python's `sort_keys=True` form.
  return JSON.stringify({
    classicalAlgorithm: 'Ed25519',
    classicalSignature: classical.toString('base64url'),
    postQuantumAlgorithm: key.pqAlgorithm,
    postQuantumSignature: postQuantum.toString('base64url'),
    signedAt: opts.signedAt ?? new Date().toISOString(),
    transitionMode: (opts.phase ?? DEFAULT_PHASE) >= 3 ? 'strict' : 'hybrid',
    type: HYBRID_TYPE,
  });
}

// ---------------------------------------------------------------------------------------------
// Wiring for EAL and ConsentManager (hybrid by default, key required, strict verification).
// ---------------------------------------------------------------------------------------------

function requireKey(what: string, key: unknown): void {
  if (!key || typeof key !== 'object') {
    throw new Error(`${what} requires a hybrid key: records are never written unsigned or classically signed. `
      + 'Supply one (generateHybridKeyPair / hybridKeyPairFromSeeds); the deployer owns key storage.');
  }
}

function warnIfLowered(what: string, policy: HybridPolicy): void {
  if ((policy.phase ?? DEFAULT_PHASE) < 3) {
    console.warn(`${what}: migration phase ${policy.phase} selected explicitly; legacy or forged classical signatures are not fully rejected (strict default is phase 3)`);
  }
  if (policy.pqOnly) {
    console.warn(`${what}: pqOnly=true: the Ed25519 half is NOT checked; a break of ML-DSA alone would let forged signatures verify`);
  }
  if (policy.acceptLegacyEd25519) {
    console.warn(`${what}: accepting legacy Ed25519-only signatures (acceptLegacyEd25519=true)`);
  }
}

/** `signer(bytes) -> string` producing hybrid signatures; usable for EAL and consent tokens. */
export function hybridSigner(key: HybridKeyPair, opts: SignOptions = {}): (bytes: Uint8Array) => string {
  requireKey('hybridSigner', key);
  return (bytes) => signHybrid(bytes, key, opts);
}

/** `verifier(bytes, signature) -> boolean` using public key material only. Strict (phase 3) by default. */
export function hybridVerifier(key: HybridPublicKey, policy: HybridPolicy = {}): (bytes: Uint8Array, signature: string) => boolean {
  requireKey('hybridVerifier', key);
  warnIfLowered('hybridVerifier', policy);
  const pub = publicKeyOf(key);
  return (bytes, signature) => verifyHybrid(bytes, signature, pub, policy);
}

export interface HybridWiringOptions {
  /** Verification policy; default is strict phase 3. */
  policy?: HybridPolicy;
}

/**
 * An EAL that signs every entry with the hybrid key and verifies with the same key's public half.
 * Throws if no key is given. Import from `@ocp/ethics/post-quantum`; the main package stays dependency-free.
 */
export function createHybridEAL(
  nodeId: string, key: HybridKeyPair, options: Omit<EALOptions, 'signer' | 'verifier'> & HybridWiringOptions = {},
): EAL {
  requireKey('createHybridEAL', key);
  const { policy, ...rest } = options;
  return new EAL(nodeId, { ...rest, signer: hybridSigner(key), verifier: hybridVerifier(key, policy) });
}

/** Verifier for `ConsentManager` trusting a single issuer key. Strict by default. */
export function hybridConsentVerifier(key: HybridPublicKey, policy: HybridPolicy = {}): ConsentVerifier {
  const inner = hybridVerifier(key, policy);
  return (token) => inner(consentSigningBytes(token), token.signature);
}

/** A ConsentManager that verifies hybrid-signed tokens. Throws if no key is given. */
export function createHybridConsentManager(
  key: HybridPublicKey, options: Omit<ConsentManagerOptions, 'verifier'> & HybridWiringOptions = {},
): ConsentManager {
  requireKey('createHybridConsentManager', key);
  const { policy, ...rest } = options;
  return new ConsentManager({ ...rest, verifier: hybridConsentVerifier(key, policy) });
}
