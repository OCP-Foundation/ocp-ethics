/** Strict hybrid defaults and EAL / consent wiring (test plan A3, A7, B1, B2, B5, B7, B8, I1). */
import test from 'node:test';
import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import {
  DEFAULT_PHASE, createHybridConsentManager, createHybridEAL, generateHybridKeyPair, hybridSigner,
  hybridVerifier, pqSupported, publicKeyOf, signHybrid, verifyHybrid,
} from '../src/post-quantum';

const skip = pqSupported() ? false : 'ML-DSA not supported by this Node/OpenSSL (needs Node >= 24)';

function legacySig(kp: ReturnType<typeof generateHybridKeyPair>, msg: Uint8Array): string {
  const priv = nodeCrypto.createPrivateKey({ key: Buffer.from(kp.classicalSeed), format: 'raw-private', asymmetricKeyType: 'ed25519' } as never);
  return nodeCrypto.sign(null, msg, priv).toString('hex');
}

test('default phase is 3 and legacy Ed25519-only is rejected by default', { skip }, () => {
  assert.equal(DEFAULT_PHASE, 3);
  const kp = generateHybridKeyPair();
  const msg = Buffer.from('m');
  assert.equal(verifyHybrid(msg, legacySig(kp, msg), publicKeyOf(kp)), false);          // B1
  assert.equal(verifyHybrid(msg, signHybrid(msg, kp), publicKeyOf(kp)), true);
  const d = JSON.parse(signHybrid(msg, kp));
  d.postQuantumSignature = '';
  assert.equal(verifyHybrid(msg, JSON.stringify(d), publicKeyOf(kp)), false);           // B5
});

test('explicit opt-ins still work and warn (B7, B8, I1)', { skip }, () => {
  const kp = generateHybridKeyPair();
  const msg = Buffer.from('m');
  const warnings: string[] = [];
  const orig = console.warn;
  console.warn = (m: string) => { warnings.push(String(m)); };
  try {
    const archive = hybridVerifier(publicKeyOf(kp), { acceptLegacyEd25519: true });
    assert.equal(archive(msg, legacySig(kp, msg)), true);
    const p1 = hybridVerifier(publicKeyOf(kp), { phase: 1 });
    assert.equal(p1(msg, legacySig(kp, msg)), true);
  } finally { console.warn = orig; }
  assert.equal(warnings.length, 2);
  assert.ok(warnings.some((w) => w.includes('legacy')) && warnings.some((w) => w.includes('phase 1')));
  // the live default is unchanged by the archive verifier
  assert.equal(hybridVerifier(publicKeyOf(kp))(msg, legacySig(kp, msg)), false);       // C3
});

test('wiring without a key fails loudly and never writes unsigned records', () => {
  assert.throws(() => createHybridEAL('n', undefined as never), /requires a hybrid key/);
  assert.throws(() => createHybridConsentManager(undefined as never), /requires a hybrid key/);
  assert.throws(() => hybridSigner(undefined as never), /requires a hybrid key/);
});

test('hybrid EAL entries are hybrid-signed and the chain verifies (A7)', { skip }, async () => {
  const kp = generateHybridKeyPair();
  const eal = createHybridEAL('node-1', kp);
  const e = await eal.log('m1', 'knowledge_share', 'a', 'b', 'PASS');
  assert.ok(e.signature!.startsWith('{'));
  assert.equal(JSON.parse(e.signature!).transitionMode, 'pq_only');
  assert.equal(await eal.verifyChain(), true);
});

test('hybrid consent tokens validate by default; legacy ones are rejected (A3, B2)', { skip }, async () => {
  const kp = generateHybridKeyPair();
  const cm = createHybridConsentManager(publicKeyOf(kp));
  const expiresAt = new Date(Date.now() + 3600_000).toISOString();
  const good = cm.issue({ scope: 'research', basis: 'patient_consent', expiresAt, issuer: 'iss', signer: hybridSigner(kp) });
  assert.equal(await cm.validateToken(good, 'research'), true);
  const legacy = cm.issue({ scope: 'research', basis: 'patient_consent', expiresAt, issuer: 'iss',
    signer: (b) => legacySig(kp, b) });
  assert.equal(await cm.validateToken(legacy, 'research'), false);
});
