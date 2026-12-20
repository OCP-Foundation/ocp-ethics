import test from 'node:test';
import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import {
  PKCEChallenge, OAuthConfig, OAuthToDIDMapper, IDTokenValidator, fnmatchcase, sha256Hex, sha3_256Hex, randomUUID,
} from '../src/index';
import { base64url } from '../src/util';
import { loadJson } from './helpers';

test('sha256 / sha3-256 match node:crypto across block boundaries', () => {
  for (const n of [0, 1, 2, 3, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 135, 136, 137, 271, 272, 300, 1000]) {
    const data = nodeCrypto.randomBytes(n);
    assert.equal(sha256Hex(data), nodeCrypto.createHash('sha256').update(data).digest('hex'), `sha256 len ${n}`);
    assert.equal(sha3_256Hex(data), nodeCrypto.createHash('sha3-256').update(data).digest('hex'), `sha3 len ${n}`);
  }
  assert.equal(sha3_256Hex(''), 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a');
});

test('base64url has no padding and round-trips node output', () => {
  for (let n = 0; n < 40; n++) {
    const b = nodeCrypto.randomBytes(n);
    assert.equal(base64url(b), b.toString('base64url'));
  }
});

test('PKCE S256: RFC 7636 appendix B vector (base64url, no padding)', () => {
  const v = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const c = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
  assert.equal(PKCEChallenge.challengeFor(v), c);
  assert.equal(PKCEChallenge.verify(v, c), true);
  assert.equal(PKCEChallenge.verify(v, c.slice(0, -1) + 'A'), false);
  assert.equal(loadJson('test', 'fixtures', 'python_interop.json').pkce.challenge, c, 'Python agrees');
});

test('PKCE generate: verifier length/charset, challenge matches, state is unguessable', () => {
  const [v, c] = PKCEChallenge.generate();
  assert.equal(v.length, 86);
  assert.match(v, /^[A-Za-z0-9_-]+$/);
  assert.equal(c.length, 43);
  assert.equal(c, nodeCrypto.createHash('sha256').update(v).digest('base64url'));
  const s1 = PKCEChallenge.generateState();
  assert.notEqual(s1, PKCEChallenge.generateState());
  assert.ok(s1.length >= 43);
  assert.equal(PKCEChallenge.verify('short', PKCEChallenge.challengeFor('short')), false);
});

test('OAuthConfig never leaks the client secret', () => {
  const cfg = new OAuthConfig({ authorizationEndpoint: 'https://a', tokenEndpoint: 'https://t', clientId: 'cid', clientSecret: 'S3CR3T-VALUE' });
  for (const out of [String(cfg), JSON.stringify(cfg), `${cfg}`, JSON.stringify({ nested: cfg }),
    require('node:util').inspect(cfg)]) {
    assert.ok(!out.includes('S3CR3T-VALUE'), out);
  }
  assert.equal(cfg.clientSecret, 'S3CR3T-VALUE'); // still usable by the owner
  assert.ok(!Object.keys(cfg).includes('clientSecret'));
});

test('OAuthToDIDMapper keys are unambiguous', () => {
  const m = new OAuthToDIDMapper();
  assert.notEqual(m.getOrCreateDID('b:c', 'a'), m.getOrCreateDID('c', 'a:b'));
  assert.equal(m.getOrCreateDID('s', 'p'), m.getOrCreateDID('s', 'p'));
  assert.throws(() => m.getOrCreateDID('', 'p'));
});

test('IDTokenValidator fails closed without a verifier and checks claims', async () => {
  const now = 1_000_000;
  const claims = { iss: 'https://idp', aud: 'cid', exp: now + 100, sub: 'u', nonce: 'n1' };
  const none = new IDTokenValidator('https://idp', 'cid', undefined, 60, () => now);
  assert.equal((await none.validateToken('t', 'n1'))[0], false);
  const v = new IDTokenValidator('https://idp', 'cid', () => claims, 60, () => now);
  assert.equal((await v.validateToken('t', 'n1'))[0], true);
  assert.equal((await v.validateToken('t', 'other'))[1], 'nonce mismatch');
  const expired = new IDTokenValidator('https://idp', 'cid', () => ({ ...claims, exp: now - 1000 }), 60, () => now);
  assert.equal((await expired.validateToken('t', 'n1'))[1], 'token expired');
});

test('fnmatchcase matches Python semantics', () => {
  assert.equal(fnmatchcase('cap:custom:mil:lethal_force', 'cap:custom:*:lethal_force'), true);
  assert.equal(fnmatchcase('cap:custom:a:b:lethal_force', 'cap:custom:*:lethal_force'), true);
  assert.equal(fnmatchcase('cap:custom:mil:lethal_forces', 'cap:custom:*:lethal_force'), false);
  assert.equal(fnmatchcase('abc', 'a?c'), true);
  assert.equal(fnmatchcase('abc', 'a[a-c]c'), true);
  assert.equal(fnmatchcase('adc', 'a[a-c]c'), false);
  assert.equal(fnmatchcase('abc', 'a[!x]c'), true);
  assert.equal(fnmatchcase('a.c', 'a.c'), true);
  assert.equal(fnmatchcase('abc', 'a.c'), false);
  assert.equal(fnmatchcase('A', 'a'), false, 'case sensitive');
});

test('randomUUID works with and without crypto.randomUUID', () => {
  assert.match(randomUUID(), /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  const g = globalThis as any;
  const orig = Object.getOwnPropertyDescriptor(globalThis, 'crypto')!;
  Object.defineProperty(globalThis, 'crypto', {
    configurable: true, writable: true,
    value: { getRandomValues: (a: Uint8Array) => nodeCrypto.randomFillSync(a) },
  });
  try {
    const id = randomUUID();
    assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    g.crypto = undefined;
    assert.throws(() => randomUUID(), /WebCrypto/);
  } finally {
    Object.defineProperty(globalThis, 'crypto', orig);
  }
});
