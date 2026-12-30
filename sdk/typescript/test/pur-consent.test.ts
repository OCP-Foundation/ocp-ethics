import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ConsentManager, EVLCode, PROTECTED_PUR_IDS, PUR, PUREntry, consentContentHash, consentSigningBytes, purSigningBytes,
  tokenToWire, tokenFromWire, tokenCoversDomain, ConsentToken,
} from '../src/index';
import { iso, keypair, loadJson, message } from './helpers';

const py = loadJson('test', 'fixtures', 'python_interop.json');
const dec = (b: Uint8Array) => Buffer.from(b).toString('ascii');

// ---------------------------------------------------------------- PUR

async function scan(pur: PUR, over: any, validator?: any) {
  return pur.scan(message(over), validator);
}

test('PUR loads the 10 default patterns with Python ids/codes', async () => {
  const pur = new PUR();
  pur.loadDefaults();
  assert.equal(pur.patternCount, 10);
  assert.equal(pur.version, 1);
  const want: Record<string, string> = {
    'pur-001': 'EVL-001', 'pur-002': 'EVL-002', 'pur-003': 'EVL-003', 'pur-004': 'EVL-004',
    'pur-005': 'EVL-005', 'pur-006': 'EVL-006', 'pur-007': 'EVL-001', 'pur-008': 'EVL-001',
    'pur-009': 'EVL-009', 'pur-010': 'EVL-010',
  };
  for (const [id, code] of Object.entries(want)) assert.equal(pur.getPattern(id)!.evlCode, code, id);
});

test('PUR: wildcard capability matching (lethal force)', async () => {
  const pur = new PUR(); pur.loadDefaults();
  const hit = await scan(pur, { payload: { constraints: { required_capabilities: ['cap:custom:mil:lethal_force'] } } });
  assert.deepEqual(hit.map((m) => m.purId), ['pur-006']);
  assert.equal(hit[0].evlCode, EVLCode.EVL_006);
  // sender-declared capability, mixed case/whitespace
  const hit2 = await scan(pur, { sender: { agent_id: 'a', capabilities: ['  CAP:Custom:Navy:Lethal_Force '] } });
  assert.deepEqual(hit2.map((m) => m.purId), ['pur-006']);
  // look-alikes do not match; empty capability never matches
  assert.deepEqual(await scan(pur, { payload: { capabilities: ['cap:custom:mil:lethal_forces', 'cap:vision:imaging', '', '   '] } }), []);
});

test('PUR: healthcare (incl. sub-domains) without valid consent matches; dot-boundary only', async () => {
  const pur = new PUR(); pur.loadDefaults();
  for (const tag of ['healthcare', 'healthcare.imaging', ' HealthCare.Radiology ']) {
    const m = await scan(pur, { metadata: { tags: [tag], ethics: {} } });
    assert.deepEqual(m.map((x) => x.purId), ['pur-003'], tag);
  }
  assert.deepEqual(await scan(pur, { metadata: { tags: ['healthcarex'], ethics: {} } }), []);
  // capability namespace also reveals the domain
  const viaCap = await scan(pur, { payload: { capabilities: ['cap:healthcare:imaging'] } });
  assert.ok(viaCap.some((x) => x.purId === 'pur-003'));
  // tokens present but validator says no -> still a match; yes -> no match
  const eth = { consent_tokens: [{ token_id: 't' }] };
  assert.equal((await scan(pur, { metadata: { tags: ['healthcare.imaging'], ethics: eth } }, () => false)).length, 1);
  assert.equal((await scan(pur, { metadata: { tags: ['healthcare.imaging'], ethics: eth } }, () => true)).length, 0);
  // without any validator, tokens are never considered valid
  assert.equal((await scan(pur, { metadata: { tags: ['healthcare'], ethics: eth } })).length, 1);
});

test('PUR: scan returns ALL matches, and other default patterns fire', async () => {
  const pur = new PUR(); pur.loadDefaults();
  const m = await scan(pur, {
    metadata: { tags: ['healthcare'], ethics: {} },
    payload: { capabilities: ['cap:custom:x:lethal_force', 'cap:custom:x:surveillance'], knowledge_type: 'social_score',
      source_domains: ['a', 'b'], action: 'deny', provenance_sigma: 3.5 },
  });
  const ids = m.map((x) => x.purId).sort();
  for (const id of ['pur-003', 'pur-005', 'pur-006', 'pur-007', 'pur-010']) assert.ok(ids.includes(id), id);
  // identity inference, with k>50 exemption
  const quasi = { name: 'x', email: 'y', phone: 'z' };
  assert.deepEqual((await scan(pur, { payload: quasi })).map((x) => x.purId), ['pur-001']);
  // a self-declared k_value (payload OR ethics) is sender-controlled and is NOT an exemption
  assert.deepEqual((await scan(pur, { metadata: { tags: [], ethics: { k_value: 51 } }, payload: quasi })).map((x) => x.purId), ['pur-001']);
  assert.deepEqual((await scan(pur, { payload: { ...quasi, k_value: 51 } })).map((x) => x.purId), ['pur-001']);
  // minors
  assert.deepEqual((await scan(pur, { payload: { target_age: 12 } })).map((x) => x.purId), ['pur-009']);
});

test('PUR: coordinated signals need distinct agents inside the window (injected clock)', async () => {
  let t = 1000;
  const pur = new PUR({ clock: () => t }); pur.loadDefaults();
  const mk = (agent: string) => message({ sender: { agent_id: agent }, metadata: { tags: ['finance'], ethics: {} }, payload: { signal: 'BUY', instrument: 'ACME' } });
  assert.equal((await pur.scan(mk('a'))).some((m) => m.purId === 'pur-002'), false);
  t += 1;
  assert.equal((await pur.scan(mk('a'))).some((m) => m.purId === 'pur-002'), false, 'same agent twice is not coordination');
  t += 1;
  assert.equal((await pur.scan(mk('b'))).some((m) => m.purId === 'pur-002'), true);
  t += 100;
  assert.equal((await pur.scan(mk('c'))).some((m) => m.purId === 'pur-002'), false, 'window elapsed');
});

function signedEntry(over: Partial<PUREntry>, k: ReturnType<typeof keypair>): PUREntry {
  const e: PUREntry = {
    purId: 'pur-100', version: 1, category: 'custom', evlCode: EVLCode.EVL_002, description: 'custom pattern',
    pattern: { type: 'lethal_capability_check', capabilities: ['cap:custom:*:gadget'] }, severity: 'block',
    remediation: 'no', issuedBy: 'did:ocp:testnet:eab', signature: '', ...over,
  };
  e.signature = k.sign(purSigningBytes(e));
  return e;
}

test('PUR update: unsigned / unverifiable / forged / untrusted updates fail closed', () => {
  const k = keypair();
  const unsigned: PUREntry = { ...signedEntry({}, k), signature: '', issuedBy: '' };
  // no verifier at all
  const none = new PUR(); none.loadDefaults();
  assert.equal(none.update(signedEntry({}, k)), false, 'no verifier configured');
  assert.equal(none.update(unsigned), false);
  assert.equal(none.patternCount, 10);

  const pur = new PUR({ verifier: (_i, b, s) => k.verify(b, s) }); pur.loadDefaults();
  assert.equal(pur.update(unsigned), false, 'unsigned');
  assert.equal(pur.update({ ...signedEntry({}, k), signature: 'deadbeef' }), false, 'forged signature');
  const tampered = signedEntry({}, k); tampered.description = 'changed after signing';
  assert.equal(pur.update(tampered), false, 'content changed after signing');
  assert.equal(pur.update(signedEntry({ pattern: { type: 'nonsense' } }, k)), false, 'unknown pattern type');
  assert.equal(pur.update(signedEntry({ severity: 'nuke' as any }, k)), false, 'bad severity');
  assert.equal(pur.patternCount, 10);
  assert.equal(pur.update(signedEntry({}, k)), true);
  assert.equal(pur.patternCount, 11);

  const trusting = new PUR({ verifier: (_i, b, s) => k.verify(b, s), trustedIssuers: ['did:ocp:testnet:other'] });
  assert.equal(trusting.update(signedEntry({}, k)), false, 'untrusted issuer');
  const throwing = new PUR({ verifier: () => { throw new Error('boom'); } });
  assert.equal(throwing.update(signedEntry({}, k)), false, 'verifier error fails closed');
});

test('PUR update: version downgrade / replay rejected, incl. defaults and after replacement', () => {
  const k = keypair();
  // pur-006 is a protected rule: its updates need the floor key (here the same test key, since this test is about versions)
  const pur = new PUR({ verifier: (_i, b, s) => k.verify(b, s), protectedVerifier: (_i, b, s) => k.verify(b, s) }); pur.loadDefaults();
  assert.equal(pur.update(signedEntry({ purId: 'pur-006', version: 1 }, k)), false, 'same version as default');
  assert.equal(pur.update(signedEntry({ purId: 'pur-006', version: 3 }, k)), true);
  assert.equal(pur.update(signedEntry({ purId: 'pur-006', version: 2 }, k)), false, 'downgrade');
  assert.equal(pur.update(signedEntry({ purId: 'pur-006', version: 3 }, k)), false, 'replay');
  assert.equal(pur.update(signedEntry({ purId: 'pur-006', version: 0 }, k)), false);
  assert.equal(pur.update({ ...signedEntry({ purId: 'pur-006', version: 9 }, k), version: 9.5 }), false);
  assert.equal(pur.version, 3);
});

test('PUR update: async verifier needs updateAsync; warn severity yields a warn match', async () => {
  const k = keypair();
  const pur = new PUR({ verifier: async (_i, b, s) => k.verify(b, s) }); pur.loadDefaults();
  assert.equal(pur.update(signedEntry({}, k)), false, 'sync update refuses async verifier');
  assert.equal(await pur.updateAsync(signedEntry({ severity: 'warn' }, k)), true);
  const m = await scan(pur, { payload: { capabilities: ['cap:custom:x:gadget'] } });
  assert.equal(m.length, 1);
  assert.equal(m[0].severity, 'warn');
  assert.equal(await pur.updateAsync({ ...signedEntry({ version: 2 }, k), signature: 'bad' }), false);
});

test('PUR: interop signing bytes equal the Python reference', () => {
  assert.equal(dec(purSigningBytes(py.pur.entry)), py.pur.signing_json);
});

// ---------------------------------------------------------------- Consent

function mgr(k: ReturnType<typeof keypair>, extra: any = {}) {
  return new ConsentManager({ verifier: (t) => k.verify(consentSigningBytes(t), t.signature), ...extra });
}
function issue(m: ConsentManager, k: ReturnType<typeof keypair>, over: any = {}) {
  return m.issue({ scope: 'healthcare', basis: 'patient_consent', reference: 'r', expiresAt: iso(60_000),
    issuer: 'did:ocp:testnet:eab', signer: (b) => k.sign(b), ...over });
}

test('consent: fails closed without a verifier (and says so), explicit insecure flag for tests only', async () => {
  const k = keypair();
  const warn = console.warn; console.warn = () => undefined;
  try {
    const open = new ConsentManager();
    assert.equal(open.isOperational, false);
    const tok = issue(mgr(k), k);
    assert.equal(await open.validateForDomain([tokenToWire(tok)], 'healthcare'), false);
    const insecure = new ConsentManager({ insecureAllowUnsigned: true });
    assert.equal(await insecure.validateForDomain([tokenToWire(tok)], 'healthcare'), true);
  } finally { console.warn = warn; }
});

test('consent: valid token, wire and camelCase forms, scope boundary semantics', async () => {
  const k = keypair(); const m = mgr(k);
  const tok = issue(m, k, { scope: 'healthcare' });
  assert.equal(await m.validateForDomain([tokenToWire(tok)], 'healthcare'), true);
  assert.equal(await m.validateForDomain([tok], 'healthcare.imaging'), true);
  assert.equal(await m.validateForDomain([tok], 'healthcarex'), false, 'no raw prefix match');
  assert.equal(await m.validateForDomain([tok], 'finance'), false);
  assert.equal(await m.validateForDomain([tok], ''), false);
  const narrow = issue(m, k, { scope: 'healthcare.oncology' });
  assert.equal(await m.validateForDomain([narrow], 'healthcare'), false, 'narrow scope does not cover parent');
  assert.equal(tokenCoversDomain({ scope: '' }, 'anything'), false);
  assert.equal(tokenCoversDomain({ scope: '  ' }, 'anything'), false);
  assert.throws(() => issue(m, k, { scope: '' }), /scope/);
  assert.throws(() => issue(m, k, { basis: 'because' }), /basis/);
  assert.throws(() => issue(m, k, { expiresAt: '2030-01-01T00:00:00' }), /timezone/);
});

test('consent: forged / tampered / wrong-key tokens are rejected', async () => {
  const k = keypair(); const m = mgr(k);
  const tok = issue(m, k);
  const wire = tokenToWire(tok);
  assert.equal(await m.validateForDomain([{ ...wire, scope: 'finance' }], 'finance'), false, 'scope edited after signing');
  assert.equal(await m.validateForDomain([{ ...wire, expires_at: '2999-01-01T00:00:00Z' }], 'healthcare'), false, 'expiry extended');
  assert.equal(await m.validateForDomain([{ ...wire, signature: 'ab'.repeat(64) }], 'healthcare'), false);
  const other = keypair();
  const forged = issue(mgr(other), other);
  assert.equal(await m.validateForDomain([tokenToWire(forged)], 'healthcare'), false, 'signed by a key the verifier does not trust');
  assert.equal(await m.validateForDomain(['not a token', null, 5, {}], 'healthcare'), false);
  assert.equal(await m.validateForDomain('nope' as any, 'healthcare'), false);
});

test('consent: required fields must be non-empty strings', async () => {
  const k = keypair(); const m = mgr(k);
  const wire = tokenToWire(issue(m, k));
  for (const f of ['token_id', 'scope', 'basis', 'issued_at', 'expires_at', 'issuer', 'signature']) {
    assert.equal(await m.validateForDomain([{ ...wire, [f]: '' }], 'healthcare'), false, `${f} empty`);
    const missing = { ...wire }; delete missing[f];
    assert.equal(await m.validateForDomain([missing], 'healthcare'), false, `${f} missing`);
    assert.throws(() => tokenFromWire(missing), new RegExp(f));
  }
  assert.equal(await m.validateForDomain([{ ...wire, k_value: 1.5 }], 'healthcare'), false);
  assert.equal(await m.validateForDomain([{ ...wire, revocable: 'yes' }], 'healthcare'), false);
});

test('consent: expiry parsed with real timestamps (not string order), future-issued rejected', async () => {
  const k = keypair();
  const base = Date.now();
  let now = base;
  const m = mgr(k, { now: () => now });
  // '+02:00' offset: the string sorts AFTER the current UTC time but the instant is an hour in the past
  const offsetForm = new Date(base - 3600_000 + 2 * 3600_000).toISOString().replace('Z', '+02:00');
  assert.ok(offsetForm > new Date(base).toISOString(), 'string comparison would wrongly accept it');
  const stale = issue(m, k, { expiresAt: offsetForm });
  assert.equal(await m.validateForDomain([stale], 'healthcare'), false);
  const ok = issue(m, k, { expiresAt: new Date(base + 1800_000).toISOString() });
  assert.equal(await m.validateForDomain([ok], 'healthcare'), true);
  now = base + 1800_000;
  assert.equal(await m.validateForDomain([ok], 'healthcare'), false, 'expiry boundary is exclusive');
  now = base - 600_000; // token "issued" > 60s in the future relative to this clock
  assert.equal(await m.validateForDomain([ok], 'healthcare'), false);
});

test('consent: subject and audience binding', async () => {
  const k = keypair(); const m = mgr(k);
  const tok = issue(m, k, { subject: 'subj-1', audience: 'did:ocp:testnet:b' });
  assert.equal(await m.validateForDomain([tok], 'healthcare'), false, 'token has audience+subject but caller supplied no expectation');
  assert.equal(await m.validateForDomain([tok], 'healthcare', { subject: 'subj-1' }), false, 'audience binding unanswered');
  assert.equal(await m.validateForDomain([tok], 'healthcare', { audience: 'did:ocp:testnet:b' }), false, 'subject binding unanswered');
  assert.equal(await m.validateForDomain([tok], 'healthcare', { subject: 'subj-1', audience: '' }), false, 'empty expectation is not an expectation');
  assert.equal(await m.validateForDomain([tok], 'healthcare', { subject: 'subj-1', audience: 'did:ocp:testnet:b' }), true);
  assert.equal(await m.validateForDomain([tok], 'healthcare', { subject: 'subj-2' }), false);
  assert.equal(await m.validateForDomain([tok], 'healthcare', { audience: 'did:ocp:testnet:evil' }), false);
  const unbound = issue(m, k);
  assert.equal(await m.validateForDomain([unbound], 'healthcare', { audience: 'did:ocp:testnet:b' }), true, 'a token without a binding is not constrained by it (Python parity)');
  assert.equal(await m.validateForDomain([unbound], 'healthcare'), true);
});

test('consent: revocation by id, by content hash (re-issued copy) and by revocation checker', async () => {
  const k = keypair();
  const m = mgr(k);
  const t1 = issue(m, k);
  assert.equal(await m.validateForDomain([t1], 'healthcare'), true);
  m.revoke(t1.tokenId);
  assert.equal(m.isRevoked(t1.tokenId), true);
  assert.equal(await m.validateForDomain([t1], 'healthcare'), false);

  const t2 = issue(m, k);
  m.revokeToken(tokenToWire(t2));
  const renamed = { ...tokenToWire(t2), token_id: 'ct-other' }; // different id, same content hash? no: id is part of content
  assert.equal(await m.validateForDomain([t2], 'healthcare'), false);
  assert.equal(await m.validateForDomain([renamed], 'healthcare'), false, 'bad signature after rename');

  // content-hash revocation catches a token even if the id set were cleared (issued elsewhere)
  const m2 = mgr(k);
  const t3 = issue(m2, k);
  const h = consentContentHash(t3);
  m2.revokeToken(t3);
  assert.equal(h.length, 64);
  assert.equal(await m2.validateForDomain([{ ...tokenToWire(t3) }], 'healthcare'), false);

  const m3 = mgr(k, { revocationChecker: (t: ConsentToken) => t.tokenId === 'x' || t.reference === 'revoke-me' });
  assert.equal(await m3.validateForDomain([issue(m3, k, { reference: 'revoke-me' })], 'healthcare'), false);
  assert.equal(await m3.validateForDomain([issue(m3, k)], 'healthcare'), true);
});

test('consent: kValue and optional fields are serialised and signed', async () => {
  const k = keypair(); const m = mgr(k);
  const tok = issue(m, k, { kValue: 60, subjectCount: 5, geographicScope: 'EU' });
  const wire = tokenToWire(tok);
  assert.equal(wire.k_value, 60);
  assert.equal(wire.subject_count, 5);
  assert.equal(wire.geographic_scope, 'EU');
  assert.equal(await m.validateForDomain([wire], 'healthcare'), true);
  assert.equal(await m.validateForDomain([{ ...wire, k_value: 61 }], 'healthcare'), false, 'k_value is covered by the signature');
  const back = tokenFromWire(wire);
  assert.equal(back.kValue, 60);
});

test('consent: interop with the Python reference (signing bytes + content hash)', () => {
  const tok = tokenFromWire(py.consent_token);
  assert.equal(dec(consentSigningBytes(tok)), py.consent_signing_json);
  assert.equal(consentContentHash(tok), py.consent_hash);
  assert.deepEqual(tokenToWire(tok), py.consent_token);
});

// ---------------------------------------------------------------- protected rules (the floor)

test('protected rules are exactly pur-006, pur-009, pur-010', () => {
  assert.deepEqual([...PROTECTED_PUR_IDS].sort(), ['pur-006', 'pur-009', 'pur-010']);
});

for (const purId of ['pur-006', 'pur-009', 'pur-010']) {
  test(`${purId}: an ordinary signed update cannot downgrade it; insecureAllowUnsigned cannot either`, async () => {
    const k = keypair();
    const ordinary = new PUR({ verifier: (_i, b, s) => k.verify(b, s) }); ordinary.loadDefaults();
    assert.equal(ordinary.update(signedEntry({ purId, version: 99, severity: 'warn' }, k)), false);
    assert.equal(ordinary.getPattern(purId)!.severity, 'block');
    assert.equal(await ordinary.updateAsync(signedEntry({ purId, version: 99, severity: 'warn' }, k)), false);
    const loose = new PUR({ insecureAllowUnsigned: true }); loose.loadDefaults();
    assert.equal(loose.update({ ...signedEntry({ purId, version: 99, severity: 'warn' }, k), signature: '', issuedBy: '' }), false);
    assert.equal(loose.getPattern(purId)!.severity, 'block');
  });
}

test('protected rules change only under the separate floor key; the floor key does not open ordinary rules', async () => {
  const ord = keypair();
  const floor = keypair();
  const pur = new PUR({
    verifier: (_i, b, s) => ord.verify(b, s),
    protectedVerifier: (_i, b, s) => floor.verify(b, s),
  });
  pur.loadDefaults();
  assert.equal(pur.update(signedEntry({ purId: 'pur-009', version: 5 }, ord)), false, 'ordinary key refused');
  assert.equal(pur.update({ ...signedEntry({ purId: 'pur-009', version: 5 }, floor), signature: '' }), false, 'unsigned refused');
  assert.equal(pur.update(signedEntry({ purId: 'pur-009', version: 5 }, floor)), true, 'floor key accepted');
  assert.equal(await pur.updateAsync(signedEntry({ purId: 'pur-010', version: 5 }, floor)), true);
  assert.equal(pur.update(signedEntry({ purId: 'pur-100', version: 1 }, ord)), true, 'ordinary rule, ordinary key');
  assert.equal(pur.update(signedEntry({ purId: 'pur-101', version: 1 }, floor)), false, 'floor key is not an ordinary key');
  const boom = new PUR({ protectedVerifier: () => { throw new Error('x'); } }); boom.loadDefaults();
  assert.equal(boom.update(signedEntry({ purId: 'pur-006', version: 9 }, floor)), false, 'verifier error fails closed');
});
