/** Cross-language conformance: sdk/test-vectors/hybrid_signature_vectors.json (Python is the reference). */
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  HYBRID_TYPE, decodeHybridSignature, generateHybridKeyPair, hybridKeyPairFromSeeds, isLegacySignature,
  pqSupported, publicKeyOf, signHybrid, verifyHybrid,
} from '../src/post-quantum';
import { loadJson } from './helpers';

const V = loadJson('..', 'test-vectors', 'hybrid_signature_vectors.json');
const KEY = {
  classical: Buffer.from(V.key.classical_public_key_hex, 'hex'),
  postQuantum: Buffer.from(V.key.pq_public_key_hex, 'hex'),
};
const supported = pqSupported();
const skip = supported ? false : 'ML-DSA not supported by this Node/OpenSSL (needs Node >= 24)';

test('vector file sanity', () => {
  assert.equal(V.signature_type, HYBRID_TYPE);
  assert.equal(KEY.postQuantum.length, V.sizes.ml_dsa_65_public_key);
  assert.ok(V.cases.length >= 20);
});

for (const c of V.cases) {
  test(`vector ${c.id}: ${c.description}`, { skip }, () => {
    const got = verifyHybrid(Buffer.from(c.message_hex, 'hex'), c.signature, KEY, {
      phase: c.phase, acceptLegacyEd25519: c.accept_legacy_ed25519, pqOnly: c.pq_only === true,
    });
    assert.equal(got, c.expected);
  });
}

test('decode rejects malformed input without throwing', () => {
  for (const bad of ['', '{', '[]', '{}', 'null', '{"type":"x"}', 5, null, undefined, '{' + 'a'.repeat(70000)]) {
    assert.equal(decodeHybridSignature(bad as never), null);
  }
  assert.equal(decodeHybridSignature(JSON.stringify({
    type: HYBRID_TYPE, classicalAlgorithm: 'Ed25519', postQuantumAlgorithm: 'ML-DSA-65',
    classicalSignature: '!!', postQuantumSignature: '',
  })), null);
});

test('legacy detection', () => {
  assert.equal(isLegacySignature('ab'.repeat(64)), true);
  assert.equal(isLegacySignature('ab'.repeat(63)), false);
  assert.equal(isLegacySignature('zz'.repeat(64)), false);
  assert.equal(isLegacySignature(undefined), false);
});

test('verifyHybrid never throws on garbage', { skip }, () => {
  const msg = Buffer.from(V.message_hex, 'hex');
  for (const bad of ['', '{', 'not hex', 'ab'.repeat(64), '{}', 5 as never, null as never, '{' + 'x'.repeat(100000)]) {
    assert.equal(verifyHybrid(msg, bad, KEY), false);
  }
  assert.equal(verifyHybrid(msg, 'ab'.repeat(64), { classical: new Uint8Array(3), postQuantum: new Uint8Array(3) }), false);
});

test('phase 2 classical-only is accepted only when explicitly allowed and the PQ part is absent', { skip }, () => {
  const stripped = V.cases.find((c: any) => c.id === 'pq-stripped-p2');
  const msg = Buffer.from(stripped.message_hex, 'hex');
  assert.equal(verifyHybrid(msg, stripped.signature, KEY, { phase: 2 }), false);
  assert.equal(verifyHybrid(msg, stripped.signature, KEY, { phase: 2, acceptClassicalOnly: true }), true);
  // a present-but-corrupt PQ signature must never fall back to classical-only
  const flipped = V.cases.find((c: any) => c.id === 'pq-bitflip');
  assert.equal(verifyHybrid(Buffer.from(flipped.message_hex, 'hex'), flipped.signature, KEY,
    { phase: 2, acceptClassicalOnly: true }), false);
});

test('base64url fields are strict (padding, alphabet, trailing bits, hex form)', () => {
  const base = { type: HYBRID_TYPE, classicalAlgorithm: 'Ed25519', postQuantumAlgorithm: 'ML-DSA-65', postQuantumSignature: '' };
  const dec = (c: string) => decodeHybridSignature(JSON.stringify({ ...base, classicalSignature: c }));
  assert.notEqual(dec('AAAA'), null);            // canonical
  assert.equal(dec('AAAA='), null);              // padding
  assert.equal(dec('AA+/'), null);               // standard-base64 alphabet
  assert.equal(dec('AAAAA'), null);              // impossible length (len % 4 == 1)
  assert.equal(dec('AAB'), null);                // non-zero trailing bits ('B' = 000001)
  assert.notEqual(dec('AAA'), null);             // canonical 3-char form
  assert.equal(dec(' AAAA'), null);              // whitespace
});

// ------------------------------------------------------------------------------------ signing

const range = (from: number) => Buffer.from(Array.from({ length: 32 }, (_, i) => from + i));

test('seeds -> the same public keys as the Python reference (vector key A uses seeds 0..31 / 32..63)', { skip }, () => {
  const kp = hybridKeyPairFromSeeds(range(0), range(32));
  assert.equal(Buffer.from(kp.classical).toString('hex'), V.key.classical_public_key_hex);
  assert.equal(Buffer.from(kp.postQuantum).toString('hex'), V.key.pq_public_key_hex);
});

test('signHybrid -> verifyHybrid round trip in every phase, with public keys only', { skip }, () => {
  const kp = generateHybridKeyPair();
  const msg = Buffer.from('entry bytes');
  const sig = signHybrid(msg, kp);
  for (const phase of [0, 1, 2, 3] as const) {
    assert.equal(verifyHybrid(msg, sig, publicKeyOf(kp), { phase }), true, `phase ${phase}`);
  }
  assert.equal(Object.keys(publicKeyOf(kp)).sort().join(), 'classical,postQuantum'); // no secrets leak
  const parsed = JSON.parse(sig);
  assert.deepEqual(Object.keys(parsed), Object.keys(parsed).slice().sort());          // sorted keys
  assert.equal(parsed.type, HYBRID_TYPE);
  assert.equal(parsed.transitionMode, 'strict');                                        // strict default (phase 3)
  assert.equal(JSON.parse(signHybrid(msg, kp, { phase: 1 })).transitionMode, 'hybrid');
  assert.ok(sig.length < 5000 && !sig.includes('='));                                   // base64url, unpadded
});

test('signHybrid output is rejected after tampering, with the wrong message, or under another key', { skip }, () => {
  const kp = generateHybridKeyPair();
  const msg = Buffer.from('entry bytes');
  const sig = signHybrid(msg, kp);
  assert.equal(verifyHybrid(Buffer.from('entry byteZ'), sig, publicKeyOf(kp)), false);
  assert.equal(verifyHybrid(msg, sig, publicKeyOf(generateHybridKeyPair())), false);
  const d = JSON.parse(sig);
  const raw = Buffer.from(d.postQuantumSignature, 'base64url');
  raw[5] ^= 1;
  assert.equal(verifyHybrid(msg, JSON.stringify({ ...d, postQuantumSignature: raw.toString('base64url') }), publicKeyOf(kp)), false);
  assert.equal(verifyHybrid(msg, JSON.stringify({ ...d, postQuantumSignature: '' }), publicKeyOf(kp)), false);
});

test('ML-DSA levels: 44/65/87 sign and verify, and a level mismatch is rejected', { skip }, () => {
  for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const) {
    const kp = generateHybridKeyPair(alg);
    const msg = Buffer.from(alg);
    const sig = signHybrid(msg, kp);
    assert.equal(verifyHybrid(msg, sig, publicKeyOf(kp), { pqAlgorithm: alg }), true, alg);
    const other = alg === 'ML-DSA-65' ? 'ML-DSA-44' : 'ML-DSA-65';
    assert.equal(verifyHybrid(msg, sig, publicKeyOf(kp), { pqAlgorithm: other }), false, `${alg} as ${other}`);
  }
});

test('key derivation validates seed length and is deterministic', { skip }, () => {
  assert.throws(() => hybridKeyPairFromSeeds(Buffer.alloc(31), range(0)), RangeError);
  assert.throws(() => hybridKeyPairFromSeeds(range(0), Buffer.alloc(33)), RangeError);
  const a = hybridKeyPairFromSeeds(range(7), range(9));
  const b = hybridKeyPairFromSeeds(range(7), range(9));
  assert.deepEqual(Buffer.from(a.postQuantum), Buffer.from(b.postQuantum));
});

for (const file of ['hybrid_signature_vectors_typescript.json', 'hybrid_signature_vectors_rust.json', 'hybrid_signature_vectors_go.json']) {
test(`${file} (signed by this SDK, Rust or Go) verifies in TypeScript`, { skip }, () => {
  const T = loadJson('..', 'test-vectors', file);
  const tsKey = { classical: Buffer.from(T.key.classical_public_key_hex, 'hex'), postQuantum: Buffer.from(T.key.pq_public_key_hex, 'hex') };
  for (const c of T.cases) {
    assert.equal(verifyHybrid(Buffer.from(c.message_hex, 'hex'), c.signature, tsKey, { phase: c.phase }), c.expected, c.id);
  }
});
}

test('every small-order / non-canonical Ed25519 public key is refused (shared vector file)', () => {
  const W = loadJson('..', 'test-vectors', 'ed25519_weak_key_vectors.json');
  assert.equal(W.public_keys_hex.length, 14);
  const msg = Buffer.from(W.message_hex, 'hex');
  for (const k of W.public_keys_hex) {
    const key = { classical: Buffer.from(k, 'hex'), postQuantum: new Uint8Array(0) };
    for (const phase of [0, 1, 2] as const) {
      assert.equal(verifyHybrid(msg, W.signature_hex, key, { phase, acceptLegacyEd25519: true }), false, `${k} at phase ${phase}`);
    }
  }
});

// Test plan B9/D1: the DEFAULT policy (no phase given) gives the phase-3 verdict on every phase-3 vector.
test('default policy matches every phase-3 vector', { skip }, () => {
  const p3 = V.cases.filter((c: any) => c.phase === 3 && c.accept_legacy_ed25519 === null);
  assert.ok(p3.length >= 5 && new Set(p3.map((c: any) => c.expected)).size === 2);
  for (const c of p3) {
    assert.equal(verifyHybrid(Buffer.from(c.message_hex, 'hex'), c.signature, KEY, { pqOnly: c.pq_only === true }), c.expected, c.id);
  }
});

test('phase 3 requires BOTH halves; pqOnly is an explicit opt-in that never rescues a missing PQ half', { skip }, () => {
  const kp = generateHybridKeyPair();
  const msg = Buffer.from('entry bytes');
  const wire = JSON.parse(signHybrid(msg, kp));
  const noClassical = JSON.stringify({ ...wire, classicalSignature: '' });
  const noPq = JSON.stringify({ ...wire, postQuantumSignature: '' });
  const pub = publicKeyOf(kp);
  assert.equal(verifyHybrid(msg, noClassical, pub), false, 'default rejects a missing Ed25519 half');
  assert.equal(verifyHybrid(msg, noClassical, pub, { pqOnly: true }), true);
  assert.equal(verifyHybrid(msg, noPq, pub, { pqOnly: true }), false);
  assert.equal(verifyHybrid(msg, noClassical, pub, { phase: 1 }), false);
});
