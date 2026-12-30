/**
 * Hybrid Ed25519 + ML-DSA (FIPS 204) signature VERIFICATION for browser agents.
 *
 * Import as `@ocp/browser/post-quantum`. It is a separate entry point on purpose: the main SDK stays
 * dependency-free, and apps that never verify hybrid signatures never bundle the PQ code.
 *
 * VERIFY-ONLY. The browser identity (`BrowserIdentity`) keeps signing with non-extractable WebCrypto
 * keys (Ed25519, or ECDSA P-256). Hybrid signing would force an ML-DSA secret key into ordinary
 * JavaScript memory, where script injection could copy it, and the JS library below makes no
 * constant-time claim. Revisit when browsers expose ML-DSA through WebCrypto with non-extractable keys.
 * Verification uses public data only, so those concerns do not apply here.
 *
 * Runtime requirements (optional peer dependencies, exact versions): `@noble/post-quantum` 0.8.1 and
 * `@noble/curves` 2.5.2. `@noble/post-quantum` states it has NOT been independently audited.
 *
 * Wire format and policy match sdk/python/ocp/ethics/pq_signing.py, sdk/typescript/src/post-quantum.ts
 * and sdk/rust/src/pq.rs, and are checked against sdk/test-vectors/hybrid_signature_vectors*.json.
 * A signature string is compact JSON (type "OcpHybridSignature2026") with strict unpadded base64url
 * signature fields, or a legacy bare-hex Ed25519 signature. Verification fails closed: malformed input
 * returns false and never throws. Ed25519 is checked in strict RFC 8032 mode (no ZIP-215 leniency).
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { base64url } from '@ocp/ethics';

export const HYBRID_TYPE = 'OcpHybridSignature2026';
export const MAX_SIGNATURE_CHARS = 64 * 1024;

export type PQAlgorithm = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
/** 0 classical only, 1 both halves, 2 PQ half required, 3 strict: both halves (legacy Ed25519 rejected; `pqOnly` opts into ML-DSA alone). */
export type MigrationPhase = 0 | 1 | 2 | 3;

/** Strict default for verification. Browser identity SIGNING is unchanged (classical, non-extractable keys). */
export const DEFAULT_PHASE: MigrationPhase = 3;

const ML_DSA = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 } as const;
const ED25519_SIG_BYTES = 64;

export interface HybridPublicKey {
  /** Raw 32-byte Ed25519 public key. */
  classical: Uint8Array;
  /** Raw ML-DSA public key (1952 bytes for ML-DSA-65). */
  postQuantum: Uint8Array;
}

export interface HybridPolicy {
  /** Default 3 (strict: BOTH halves required, legacy Ed25519-only rejected). Lowering it is an explicit downgrade. */
  phase?: MigrationPhase;
  /** ML-DSA parameter set the verifier expects. Default ML-DSA-65. */
  pqAlgorithm?: PQAlgorithm;
  /** Phase 2 only: accept a classical-only signature that has NO PQ signature. Default false. */
  acceptClassicalOnly?: boolean;
  /** Accept legacy bare-hex Ed25519 signatures. Default: only while phase < 3, so never by default. */
  acceptLegacyEd25519?: boolean | null;
  /** Phase 3 only, explicit opt-in: ML-DSA alone is enough, the Ed25519 half is not checked. Default false. */
  pqOnly?: boolean;
}

export interface DecodedHybrid {
  classicalAlgorithm: string;
  postQuantumAlgorithm: string;
  classicalSignature: Uint8Array;
  postQuantumSignature: Uint8Array;
}

/**
 * Strict unpadded base64url: rejects padding, other alphabets, whitespace and non-canonical trailing
 * bits, so each byte string has exactly one accepted encoding.
 */
function b64uBytes(s: unknown): Uint8Array | null {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
    const raw = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return base64url(raw) === s ? raw : null;
  } catch {
    return null;
  }
}

function hexBytes(s: string): Uint8Array | null {
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) return null;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** Parse a hybrid signature string; null if it is not a well-formed hybrid signature. */
export function decodeHybridSignature(value: unknown): DecodedHybrid | null {
  if (typeof value !== 'string' || !value.startsWith('{') || value.length > MAX_SIGNATURE_CHARS) return null;
  let d: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(value);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    d = parsed as Record<string, unknown>;
  } catch {
    return null;
  }
  if (d.type !== HYBRID_TYPE) return null;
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

/** A legacy signature is a bare-hex 64-byte Ed25519 signature (128 hex characters). */
export function isLegacySignature(value: unknown): boolean {
  return typeof value === 'string' && value.length === 128 && /^[0-9a-fA-F]+$/.test(value);
}

function edVerify(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    if (pub.length !== 32 || sig.length !== ED25519_SIG_BYTES) return false;
    return ed25519.verify(sig, msg, pub, { zip215: false });
  } catch {
    return false;
  }
}

function pqVerify(alg: PQAlgorithm, pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    const impl = ML_DSA[alg];
    if (!impl || sig.length === 0 || pub.length !== impl.lengths.publicKey || sig.length !== impl.lengths.signature) {
      return false;
    }
    return impl.verify(sig, msg, pub); // empty FIPS 204 context, as in every OCP signature
  } catch {
    return false;
  }
}

/** Verify a signature string over `message` under `key` and `policy`. Never throws. */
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
      const raw = hexBytes(signature);
      return raw !== null && edVerify(key.classical, message, raw);
    }
    if (hybrid.postQuantumAlgorithm !== alg || hybrid.classicalAlgorithm !== 'Ed25519') return false;

    const pqOk = hybrid.postQuantumSignature.length > 0
      && pqVerify(alg, key.postQuantum, message, hybrid.postQuantumSignature);
    const cOk = hybrid.classicalSignature.length > 0 && edVerify(key.classical, message, hybrid.classicalSignature);

    if (phase >= 3) return pqOk && (cOk || policy.pqOnly === true);
    if (phase === 2) {
      return pqOk || (policy.acceptClassicalOnly === true && cOk && hybrid.postQuantumSignature.length === 0);
    }
    if (phase === 1) return pqOk && cOk;
    return cOk;
  } catch {
    return false;
  }
}

/**
 * Convenience wrapper: a `(message, signature) => boolean` verifier bound to one key and policy, the
 * shape the EAL verifier callback and the browser agent's `consentVerifier` helpers use.
 */
export function hybridVerifier(
  key: HybridPublicKey, policy: HybridPolicy = {},
): (message: Uint8Array, signature: string) => boolean {
  return (message, signature) => verifyHybrid(message, signature, key, policy);
}
