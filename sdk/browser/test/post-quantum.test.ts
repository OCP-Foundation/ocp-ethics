/**
 * Browser hybrid VERIFICATION: cross-language conformance, strictness, fail-closed behaviour, and the
 * NIST ACVP vectors run through the @noble/post-quantum library this module depends on.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { base64url } from '@ocp/ethics';
import {
  DEFAULT_PHASE, HYBRID_TYPE, decodeHybridSignature, hybridVerifier, isLegacySignature, verifyHybrid,
} from '../src/post-quantum.js';

const ROOT = path.resolve(process.cwd(), '..', '..');
const load = (...p: string[]): any => JSON.parse(fs.readFileSync(path.join(ROOT, ...p), 'utf-8'));
const unhex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, 'hex'));
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');

const VECTOR_FILES: Array<[string, number]> = [
  ['hybrid_signature_vectors.json', 30],             // signed by Python
  ['hybrid_signature_vectors_typescript.json', 8],   // signed by the TypeScript SDK
  ['hybrid_signature_vectors_rust.json', 8],         // signed by the Rust SDK
  ['hybrid_signature_vectors_go.json', 8],           // signed by the Go SDK
];

function keyOf(v: any) {
  return { classical: unhex(v.key.classical_public_key_hex), postQuantum: unhex(v.key.pq_public_key_hex) };
}

// ------------------------------------------------------------------ cross-language conformance

for (const [file, minCases] of VECTOR_FILES) {
  test(`${file}: every case matches the reference verdict`, () => {
    const v = load('sdk', 'test-vectors', file);
    const key = keyOf(v);
    assert.ok(v.cases.length >= minCases, `${file} has ${v.cases.length} cases`);
    for (const c of v.cases) {
      const got = verifyHybrid(unhex(c.message_hex), c.signature, key, {
        phase: c.phase, acceptLegacyEd25519: c.accept_legacy_ed25519, pqOnly: c.pq_only === true,
      });
      assert.equal(got, c.expected, `${c.id}: ${c.description}`);
    }
  });
}

test('noble derives the same ML-DSA public key as Python from the same seed (independent implementations)', () => {
  const v = load('sdk', 'test-vectors', 'hybrid_signature_vectors.json');
  const seed = Uint8Array.from({ length: 32 }, (_, i) => 32 + i);                    // Python vector key: pq seed 32..63
  assert.equal(hex(ml_dsa65.keygen(seed).publicKey), v.key.pq_public_key_hex);
  const edSeed = Uint8Array.from({ length: 32 }, (_, i) => i);                        // classical seed 0..31
  assert.equal(hex(ed25519.getPublicKey(edSeed)), v.key.classical_public_key_hex);
});

// ----------------------------------------------------------------- the dependency vs NIST ACVP

const NIST = load('tests', 'vectors', 'nist_acvp_pq_subset.json');
const IMPL: Record<string, typeof ml_dsa65> = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };

test('NIST ML-DSA key generation: seed -> public key', () => {
  assert.ok(NIST.mldsa_keygen.length >= 30);
  for (const t of NIST.mldsa_keygen) {
    assert.equal(hex(IMPL[t.alg].keygen(unhex(t.seed)).publicKey), t.pk.toLowerCase(), `${t.alg} tc ${t.tcId}`);
  }
});

test('NIST ML-DSA signature verification, including contexts and invalid signatures', () => {
  let ok = 0;
  let bad = 0;
  for (const t of NIST.mldsa_sigver) {
    let got: boolean;
    try {
      got = IMPL[t.alg].verify(unhex(t.signature), unhex(t.message), unhex(t.pk), { context: unhex(t.context) });
    } catch {
      got = false;
    }
    assert.equal(got, t.valid, `${t.alg} tc ${t.tcId}: ${t.reason}`);
    if (t.valid) ok++; else bad++;
  }
  assert.ok(ok >= 9 && bad >= 9);
});

test('NIST ML-DSA deterministic signature GENERATION reproduces byte for byte (expanded NIST keys)', () => {
  assert.ok(NIST.mldsa_siggen.length >= 18);
  for (const t of NIST.mldsa_siggen) {
    const sig = IMPL[t.alg].sign(unhex(t.message), unhex(t.sk), { context: unhex(t.context), extraEntropy: false });
    assert.equal(hex(sig), t.signature.toLowerCase(), `${t.alg} tc ${t.tcId}`);
  }
});

// -------------------------------------------------------------------------------- policy

/** Test-only signer: noble signs a hybrid signature in the shared wire format. */
function sign(message: Uint8Array, edSeed: Uint8Array, pqSeed: Uint8Array, alg = ml_dsa65, name = 'ML-DSA-65') {
  const kp = alg.keygen(pqSeed);
  const wire = {
    classicalAlgorithm: 'Ed25519',
    classicalSignature: base64url(ed25519.sign(message, edSeed)),
    postQuantumAlgorithm: name,
    postQuantumSignature: base64url(alg.sign(message, kp.secretKey)),
    signedAt: '2026-01-01T00:00:00.000Z',
    transitionMode: 'hybrid',
    type: HYBRID_TYPE,
  };
  return { wire, publicKey: { classical: ed25519.getPublicKey(edSeed), postQuantum: kp.publicKey } };
}

const SEED_A = Uint8Array.from({ length: 32 }, (_, i) => 100 + i);
const SEED_B = Uint8Array.from({ length: 32 }, (_, i) => 140 + i);
const MSG = new TextEncoder().encode('entry bytes');

test('round trip in every phase and at every ML-DSA level', () => {
  for (const [alg, name] of [[ml_dsa44, 'ML-DSA-44'], [ml_dsa65, 'ML-DSA-65'], [ml_dsa87, 'ML-DSA-87']] as const) {
    const { wire, publicKey } = sign(MSG, SEED_A, SEED_B, alg as typeof ml_dsa65, name);
    for (const phase of [0, 1, 2, 3] as const) {
      assert.equal(verifyHybrid(MSG, JSON.stringify(wire), publicKey, { phase, pqAlgorithm: name }), true, `${name} p${phase}`);
    }
    const other = name === 'ML-DSA-65' ? 'ML-DSA-44' : 'ML-DSA-65';
    assert.equal(verifyHybrid(MSG, JSON.stringify(wire), publicKey, { pqAlgorithm: other }), false, `${name} as ${other}`);
  }
});

test('tampering, stripping and wrong keys are rejected; phase 2 classical-only is opt-in and PQ-absent only', () => {
  const { wire, publicKey } = sign(MSG, SEED_A, SEED_B);
  const good = JSON.stringify(wire);
  assert.equal(verifyHybrid(new TextEncoder().encode('entry byteZ'), good, publicKey), false);
  assert.equal(verifyHybrid(MSG, good, sign(MSG, SEED_B, SEED_A).publicKey), false, 'wrong key');
  const flip = (field: 'classicalSignature' | 'postQuantumSignature') => {
    const raw = Buffer.from(wire[field], 'base64url');
    raw[5] ^= 1;
    return JSON.stringify({ ...wire, [field]: raw.toString('base64url') });
  };
  assert.equal(verifyHybrid(MSG, flip('postQuantumSignature'), publicKey), false);
  assert.equal(verifyHybrid(MSG, flip('classicalSignature'), publicKey, { phase: 1 }), false, 'phase 1 needs both halves');
  assert.equal(verifyHybrid(MSG, flip('classicalSignature'), publicKey), false, 'default phase 3: both halves are required');
  assert.equal(verifyHybrid(MSG, flip('classicalSignature'), publicKey, { pqOnly: true }), true, 'explicit pqOnly opt-in');
  assert.equal(verifyHybrid(MSG, JSON.stringify({ ...wire, postQuantumSignature: '' }), publicKey), false, 'default: PQ stripped');
  const stripped = JSON.stringify({ ...wire, postQuantumSignature: '' });
  assert.equal(verifyHybrid(MSG, stripped, publicKey, { phase: 1 }), false);
  assert.equal(verifyHybrid(MSG, stripped, publicKey, { phase: 2 }), false);
  assert.equal(verifyHybrid(MSG, stripped, publicKey, { phase: 2, acceptClassicalOnly: true }), true);
  assert.equal(verifyHybrid(MSG, flip('postQuantumSignature'), publicKey, { phase: 2, acceptClassicalOnly: true }), false,
    'a present-but-corrupt PQ half must never fall back to classical-only');
  assert.equal(verifyHybrid(MSG, JSON.stringify({ ...wire, classicalSignature: '' }), publicKey, { phase: 3 }), false);
  assert.equal(verifyHybrid(MSG, JSON.stringify({ ...wire, classicalSignature: '' }), publicKey, { phase: 3, pqOnly: true }), true);
  assert.equal(verifyHybrid(MSG, JSON.stringify({ ...wire, postQuantumSignature: '' }), publicKey, { phase: 3, pqOnly: true }), false, 'pqOnly never rescues a missing PQ half');
});

test('legacy Ed25519 follows the phase policy', () => {
  const { publicKey } = sign(MSG, SEED_A, SEED_B);
  const legacy = hex(ed25519.sign(MSG, SEED_A));
  assert.equal(isLegacySignature(legacy), true);
  for (const [phase, expected] of [[0, true], [1, true], [2, true], [3, false]] as const) {
    assert.equal(verifyHybrid(MSG, legacy, publicKey, { phase }), expected, `phase ${phase}`);
  }
  assert.equal(verifyHybrid(MSG, legacy, publicKey, { phase: 1, acceptLegacyEd25519: false }), false);
  assert.equal(verifyHybrid(MSG, legacy, publicKey, { phase: 3, acceptLegacyEd25519: true }), true);
  assert.equal(verifyHybrid(new TextEncoder().encode('other'), legacy, publicKey), false);
});

test('Ed25519 is verified in strict RFC 8032 mode: a non-canonical public key that ZIP-215 accepts is refused', () => {
  // y = p + 1 (2^255 - 18) is a NON-canonical encoding of the identity point. With S = 0 and R = identity,
  // [S]B = R + [k]A holds for every message, so a ZIP-215 (lenient) verifier accepts it.
  const nonCanonicalKey = Uint8Array.from([0xee, ...new Array(30).fill(0xff), 0x7f]);
  const sig = new Uint8Array(64);
  sig[0] = 0x01; // R = identity (canonical), S = 0
  assert.equal(ed25519.verify(sig, MSG, nonCanonicalKey, { zip215: true }), true, 'sanity: the lenient mode accepts it');
  assert.equal(ed25519.verify(sig, MSG, nonCanonicalKey, { zip215: false }), false, 'sanity: strict mode refuses it');
  const { publicKey } = sign(MSG, SEED_A, SEED_B);
  const forgedKey = { classical: nonCanonicalKey, postQuantum: publicKey.postQuantum };
  assert.equal(verifyHybrid(MSG, hex(sig), forgedKey, { phase: 1 }), false, 'legacy-form signature under the weak key');
  assert.equal(verifyHybrid(MSG, hex(sig), forgedKey, { phase: 0 }), false);
});

test('hybridVerifier binds a key and policy into a plain callback', () => {
  const { wire, publicKey } = sign(MSG, SEED_A, SEED_B);
  const verify = hybridVerifier(publicKey, { phase: 3 });
  assert.equal(verify(MSG, JSON.stringify(wire)), true);
  assert.equal(verify(MSG, hex(ed25519.sign(MSG, SEED_A))), false, 'phase 3 refuses legacy');
});

// -------------------------------------------------------------------------- strictness / safety

test('base64url fields are strict; null and non-string members are invalid; absent means empty', () => {
  const base = { type: HYBRID_TYPE, classicalAlgorithm: 'Ed25519', postQuantumAlgorithm: 'ML-DSA-65', postQuantumSignature: '' };
  const dec = (c: unknown) => decodeHybridSignature(JSON.stringify({ ...base, classicalSignature: c }));
  assert.notEqual(dec('AAAA'), null);
  assert.notEqual(dec('AAA'), null);
  for (const bad of ['AAAA=', 'AA+/', 'AAAAA', 'AAB', ' AAAA', 'AA AA', 'é', 'AAA=', null, 7, true, [], {}]) {
    assert.equal(dec(bad), null, `accepted ${JSON.stringify(bad)}`);
  }
  const absent: any = { ...base };
  assert.equal(decodeHybridSignature(JSON.stringify(absent))!.classicalSignature.length, 0);
});

test('malformed input is rejected without throwing', () => {
  const { wire, publicKey } = sign(MSG, SEED_A, SEED_B);
  const bad: unknown[] = ['', '{', '[]', '{}', 'null', 'x', '{"type":"x"}', '{' + 'a'.repeat(70000), 5, null, undefined,
    JSON.stringify({ ...wire, type: 'Other' }), JSON.stringify({ ...wire, classicalAlgorithm: 'Ed448' }),
    JSON.stringify({ ...wire, postQuantumAlgorithm: 'ML-DSA-44' })];
  for (const b of bad) assert.equal(verifyHybrid(MSG, b as string, publicKey), false);
  assert.equal(verifyHybrid(MSG, JSON.stringify(wire), { classical: new Uint8Array(3), postQuantum: new Uint8Array(3) }), false);
  assert.equal(verifyHybrid(MSG, 'ab'.repeat(64), { classical: new Uint8Array(32), postQuantum: new Uint8Array(0) }), false);
});

test('seeded fuzz: mutations never throw and never forge', () => {
  const { wire, publicKey } = sign(MSG, SEED_A, SEED_B);
  const good = JSON.stringify(wire);
  const original = decodeHybridSignature(good)!;
  let x = 0x9e3779b9;
  const rnd = () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; };
  const alphabet = '0123456789abcdef{}[]":,\\ \u0000zZ';
  let accepted = 0;
  for (let n = 0; n < 400; n++) {
    const chars = [...good];
    for (let k = 0; k < 1 + (rnd() % 4); k++) {
      const i = rnd() % Math.max(chars.length, 1);
      switch (rnd() % 4) {
        case 0: chars[i] = alphabet[rnd() % alphabet.length]; break;
        case 1: chars.splice(i, 0, alphabet[rnd() % alphabet.length]); break;
        case 2: chars.splice(i, 1); break;
        default: chars.length = i;
      }
    }
    const m = chars.join('');
    if (verifyHybrid(MSG, m, publicKey, { phase: 1 })) {   // explicit phase 1: any mutation of either half must be rejected
      accepted++;
      const d = decodeHybridSignature(m)!;
      assert.deepEqual(d.classicalSignature, original.classicalSignature);
      assert.deepEqual(d.postQuantumSignature, original.postQuantumSignature);
    }
  }
  assert.ok(accepted < 30, `accepted ${accepted}`);
});

// ---------------------------------------------------------------------- packaging guarantees

test('the main entry point stays dependency-free: only the post-quantum entry may import noble', () => {
  for (const f of ['src/index.ts', 'src/identity.ts']) {
    const src = fs.readFileSync(path.resolve(process.cwd(), f), 'utf-8');
    assert.ok(!/noble|post-quantum/.test(src), `${f} must not reference noble or the PQ module`);
  }
  const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf-8'));
  assert.ok(!pkg.dependencies['@noble/post-quantum'] && !pkg.dependencies['@noble/curves'], 'noble is not a hard dependency');
  assert.equal(pkg.peerDependenciesMeta['@noble/post-quantum'].optional, true);
  assert.equal(pkg.peerDependenciesMeta['@noble/curves'].optional, true);
  assert.match(pkg.peerDependencies['@noble/post-quantum'], /^\d+\.\d+\.\d+$/, 'exact pin, no range');
  assert.match(pkg.peerDependencies['@noble/curves'], /^\d+\.\d+\.\d+$/, 'exact pin, no range');
  assert.ok(pkg.exports['./post-quantum']);
});

test('the PQ module is browser-safe: no Node-only APIs', () => {
  const src = fs.readFileSync(path.resolve(process.cwd(), 'src/post-quantum.ts'), 'utf-8');
  const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.ok(!/node:|require\(|\bBuffer\b|\bprocess\b|\b__dirname\b/.test(code), 'must not use Node-only APIs');
  assert.ok(!/\bsign\s*\(|secretKey|keygen/.test(code), 'verify-only: no signing or key generation in the module');
});

test('every small-order / non-canonical Ed25519 public key is refused (shared vector file)', () => {
  const W = load('sdk', 'test-vectors', 'ed25519_weak_key_vectors.json');
  assert.equal(W.public_keys_hex.length, 14);
  const msg = unhex(W.message_hex);
  const accepted: string[] = [];
  for (const k of W.public_keys_hex) {
    const key = { classical: unhex(k), postQuantum: new Uint8Array(0) };
    for (const phase of [0, 1, 2] as const) {
      if (verifyHybrid(msg, W.signature_hex, key, { phase, acceptLegacyEd25519: true })) accepted.push(`${k.slice(0, 12)}@p${phase}`);
    }
  }
  assert.deepEqual(accepted, [], 'weak keys accepted');
});

test('default policy is strict: phase 3, legacy Ed25519-only rejected, explicit opt-ins still work', () => {
  assert.equal(DEFAULT_PHASE, 3);
  const { wire, publicKey } = sign(MSG, SEED_A, SEED_B);
  const legacy = hex(ed25519.sign(MSG, SEED_A));
  assert.equal(verifyHybrid(MSG, legacy, publicKey), false);
  assert.equal(hybridVerifier(publicKey)(MSG, legacy), false);
  assert.equal(hybridVerifier(publicKey)(MSG, JSON.stringify(wire)), true);
  assert.equal(verifyHybrid(MSG, legacy, publicKey, { acceptLegacyEd25519: true }), true);
  assert.equal(verifyHybrid(MSG, legacy, publicKey, { phase: 1 }), true);
});

// Test plan B9/D1: the DEFAULT policy (no phase given) gives the phase-3 verdict on every phase-3 vector.
for (const [file] of VECTOR_FILES) {
  test(`${file}: default policy matches every phase-3 case`, () => {
    const v = load('sdk', 'test-vectors', file);
    const key = keyOf(v);
    const p3 = v.cases.filter((c: any) => c.phase === 3 && c.accept_legacy_ed25519 === null);
    assert.ok(p3.length >= 1, 'no phase-3 cases');
    for (const c of p3) assert.equal(verifyHybrid(unhex(c.message_hex), c.signature, key, { pqOnly: c.pq_only === true }), c.expected, c.id);
  });
}
