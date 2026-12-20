/**
 * Optional key-bound identity for browser agents (WebCrypto).
 *
 * Algorithm selection: Ed25519 when the browser supports it (Chrome 137+,
 * Firefox 129+, Safari 17+), otherwise ECDSA P-256 / SHA-256, which every
 * WebCrypto implementation supports. The chosen algorithm is recorded in the
 * identity proof so verifiers know what to use. ECDSA signatures are the raw
 * IEEE-P1363 `r||s` form WebCrypto produces (not DER).
 *
 * The agent id is derived from the public key (`did:ocp:browser:<32 hex of
 * SHA-256(SPKI)>`), so the id is bound to the key: nobody can claim it without
 * the private key. Keys are generated non-extractable by default.
 */
import { base64url, sha256 } from '@ocp/ethics';

export type IdentityAlgorithm = 'Ed25519' | 'ECDSA-P256-SHA256';

export interface IdentityProof {
  algorithm: IdentityAlgorithm;
  /** base64url SubjectPublicKeyInfo (DER) */
  public_key: string;
  /** base64url signature over the canonical JSON of the message without `identity_proof` */
  signature: string;
}

function b64urlDecode(s: string): Uint8Array {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function subtle(): SubtleCrypto {
  const s = (globalThis as { crypto?: Crypto }).crypto?.subtle;
  if (!s) throw new Error('WebCrypto (crypto.subtle) is unavailable; a secure context (https) is required for key-bound identities');
  return s;
}

function algParams(alg: IdentityAlgorithm): AlgorithmIdentifier | EcdsaParams {
  return alg === 'Ed25519' ? { name: 'Ed25519' } : { name: 'ECDSA', hash: 'SHA-256' };
}

function importParams(alg: IdentityAlgorithm): AlgorithmIdentifier | EcKeyImportParams {
  return alg === 'Ed25519' ? { name: 'Ed25519' } : { name: 'ECDSA', namedCurve: 'P-256' };
}

function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export class BrowserIdentity {
  private constructor(
    readonly algorithm: IdentityAlgorithm,
    private readonly privateKey: CryptoKey,
    /** base64url SPKI */
    readonly publicKey: string,
    readonly agentId: string,
  ) {}

  /** Generate a fresh identity (Ed25519 if available, otherwise ECDSA P-256). */
  static async generate(options: { prefer?: IdentityAlgorithm } = {}): Promise<BrowserIdentity> {
    const order: IdentityAlgorithm[] = options.prefer === 'ECDSA-P256-SHA256'
      ? ['ECDSA-P256-SHA256'] : ['Ed25519', 'ECDSA-P256-SHA256'];
    let lastErr: unknown;
    for (const alg of order) {
      try {
        const params: AlgorithmIdentifier | EcKeyGenParams = alg === 'Ed25519'
          ? { name: 'Ed25519' } : { name: 'ECDSA', namedCurve: 'P-256' };
        const kp = (await subtle().generateKey(params as EcKeyGenParams, false, ['sign', 'verify'])) as CryptoKeyPair;
        return await BrowserIdentity.fromKeyPair(alg, kp);
      } catch (e) {
        lastErr = e; // e.g. NotSupportedError for Ed25519 -> fall back
      }
    }
    throw new Error(`no supported WebCrypto signature algorithm: ${String(lastErr)}`);
  }

  /** Bind an existing key pair (e.g. restored from IndexedDB). The public key must be extractable (public keys always are). */
  static async fromKeyPair(algorithm: IdentityAlgorithm, kp: CryptoKeyPair): Promise<BrowserIdentity> {
    const spki = new Uint8Array(await subtle().exportKey('spki', kp.publicKey));
    const agentId = `did:ocp:browser:${hex(sha256(spki)).slice(0, 32)}`;
    return new BrowserIdentity(algorithm, kp.privateKey, base64url(spki), agentId);
  }

  /** Sign bytes; returns a base64url signature. */
  async sign(bytes: Uint8Array): Promise<string> {
    const sig = await subtle().sign(algParams(this.algorithm), this.privateKey, bytes as BufferSource);
    return base64url(new Uint8Array(sig));
  }

  /** Verify an identity proof over `bytes`; also checks that `agentId` is the key-derived id when given. */
  static async verify(proof: IdentityProof, bytes: Uint8Array, agentId?: string): Promise<boolean> {
    try {
      if (proof.algorithm !== 'Ed25519' && proof.algorithm !== 'ECDSA-P256-SHA256') return false;
      const spki = b64urlDecode(proof.public_key);
      if (agentId !== undefined && agentId !== `did:ocp:browser:${hex(sha256(spki)).slice(0, 32)}`) return false;
      const key = await subtle().importKey('spki', spki as BufferSource, importParams(proof.algorithm), false, ['verify']);
      return await subtle().verify(algParams(proof.algorithm), key, b64urlDecode(proof.signature) as BufferSource, bytes as BufferSource);
    } catch {
      return false;
    }
  }

  /** Build the proof object for message bytes. */
  async prove(bytes: Uint8Array): Promise<IdentityProof> {
    return { algorithm: this.algorithm, public_key: this.publicKey, signature: await this.sign(bytes) };
  }
}
