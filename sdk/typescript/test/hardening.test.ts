import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthorizationManager, EAL, EVL, EVLCode, EVLMode, EventBus, PUR, PUREntry, RiskClassifier,
  SelectiveDisclosureEngine, ConsentManager, consentSigningBytes, createEvent, defaultPolicy,
  normalizeTag, normalizeTags, parseConfig, regulatedDomainsIn, tokenFromWire, tokenToWire, ConfigError,
} from '../src/index';
import { asciiStrip, domainMatches } from '../src/constants';
import { iso, keypair, message, rig } from './helpers';

function withTags(tags: string[], ethics: any = {}, extra: any = {}) {
  return message({ metadata: { tags, ethics }, ...extra });
}

// ------------------------------------------------------------ tag normalisation

test('normalizeTag strips ONLY ASCII whitespace, then Unicode-lowercases', () => {
  assert.equal(normalizeTag(' \t\n\r\f\vHealthCare \t\n\r\f\v'), 'healthcare');
  assert.equal(asciiStrip('\f x \v'), 'x');
  // JS trim() would strip these; they must survive normalisation
  for (const ws of [' ', ' ', ' ', '﻿', '　', '​', '\x1f', '\x1c', '\x85']) {
    assert.equal(normalizeTag(ws + 'healthcare'), ws.toLowerCase() + 'healthcare', JSON.stringify(ws));
    assert.notEqual(normalizeTag(ws + 'healthcare'), 'healthcare', JSON.stringify(ws));
    assert.equal(domainMatches(ws + 'healthcare', 'healthcare'), false, JSON.stringify(ws));
  }
  assert.equal(normalizeTag('ÀÉ'), 'àé');
  assert.equal(normalizeTag(5 as any), '');
  assert.deepEqual(normalizeTags([' A ', 'a', ' a']), ['a', ' a']);
});

test("'\\x1fhealthcare' is not healthcare: no consent requirement is silently created or removed, and no bypass", async () => {
  // it does not match the regulated prefix (it is a different, unregulated tag) ...
  assert.equal(regulatedDomainsIn(['\x1fhealthcare']).size, 0);
  // ... and, symmetrically, a token scope with a control-char prefix does not cover healthcare
  const r = rig();
  const bad = tokenToWire(r.token('\x1fhealthcare'));
  const res = await r.evl.validate(withTags(['healthcare'], { consent_tokens: [bad] }));
  assert.equal(res.status, 'REJECT');
  assert.ok([EVLCode.EVL_003, EVLCode.EVL_007].includes(res.code!), `got ${res.code}`);
  const good = tokenToWire(r.token(' Healthcare\n'));
  assert.equal((await r.evl.validate(withTags(['healthcare'], { consent_tokens: [good] }))).status, 'PASS');
  // NBSP-padded tag is also its own tag, never healthcare
  assert.equal(regulatedDomainsIn([' healthcare']).size, 0);
});

// ------------------------------------------------------------ risk tier lookups

test("unknown / prototype-named risk tiers are treated as 'high' (never as a plain-object lookup hit)", async () => {
  const r = rig();
  for (const tier of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'bogus', 'valueOf']) {
    // high risk + knowledge payload without bias disclosure in strict mode must reject: proves tier resolved to high
    const strict = rig({ strictBias: true });
    const res = await strict.evl.validate(message({
      payload: { knowledge_type: 'insight' }, metadata: { tags: [], ethics: { risk_tier: tier } },
    }));
    assert.equal(res.code, EVLCode.EVL_013, tier);
    assert.ok(res.checksPerformed.includes('autonomy_gate'), `${tier}: runs the full pipeline`);
  }
  const ok = await r.evl.validate(message({ metadata: { tags: [], ethics: { risk_tier: 'minimal' } } }));
  assert.equal(ok.status, 'PASS');
  assert.equal(EVLMode.fromRiskTier('__proto__').isStepEnabled('cascade_check'), true);
  assert.equal(EVLMode.fromRiskTier('constructor').isStepEnabled('autonomy_gate'), true);
  assert.equal(EVLMode.fromRiskTier(42 as any).isStepEnabled('autonomy_gate'), true);
  // a classifier returning garbage cannot lower or crash the tier
  const classifier = { classify: () => 'constructor' } as unknown as RiskClassifier;
  const strict = rig({ strictBias: true, riskClassifier: classifier });
  const res = await strict.evl.validate(message({
    payload: { knowledge_type: 'insight' }, metadata: { tags: [], ethics: { risk_tier: 'minimal' } },
  }));
  assert.equal(res.code, EVLCode.EVL_013);
});

test('EVLMode.isStepEnabled ignores prototype members', () => {
  const m = EVLMode.minimal();
  assert.equal(m.isStepEnabled('constructor'), false);
  assert.equal(m.isStepEnabled('__proto__'), false);
  assert.equal(m.isStepEnabled('toString'), false);
});

test('RiskClassifier unknown tier in a custom matrix is treated as high', () => {
  const c = new RiskClassifier({ 'zzz|*': 'constructor' as any });
  assert.equal(c.classify(['zzz'], ['cap:a:b']), 'high');
});

// ------------------------------------------------------------ consent audience / subject

test('token with an audience but no receiver (no expected audience) is rejected', async () => {
  const r = rig();
  const tok = tokenToWire(r.token('healthcare', { audience: 'did:ocp:testnet:b' }));
  const noReceiver = withTags(['healthcare'], { consent_tokens: [tok] }, { receiver: undefined });
  delete noReceiver.receiver;
  const res = await r.evl.validate(noReceiver);
  assert.equal(res.status, 'REJECT');
  assert.ok([EVLCode.EVL_003, EVLCode.EVL_007].includes(res.code!), `consent-related code, got ${res.code}`);
  const step2 = await rig({ mode: EVLMode.full() }).evl.validate(noReceiver);
  assert.equal(step2.status, 'REJECT');
  const emptyReceiver = withTags(['healthcare'], { consent_tokens: [tok] }, { receiver: { agent_id: '' } });
  assert.equal((await r.evl.validate(emptyReceiver)).status, 'REJECT');
  // with the right receiver it passes
  assert.equal((await r.evl.validate(withTags(['healthcare'], { consent_tokens: [tok] }))).status, 'PASS');
});

test('token with a subject but the caller states none is rejected; equal subject is accepted', async () => {
  const r = rig();
  const tok = tokenToWire(r.token('healthcare', { subject: 'patient-9' }));
  assert.equal((await r.evl.validate(withTags(['healthcare'], { consent_tokens: [tok] }))).status, 'REJECT');
  assert.equal((await r.evl.validate(withTags(['healthcare'], { consent_tokens: [tok], consent_subject: 'patient-9' }))).status, 'PASS');
  assert.equal((await r.evl.validate(withTags(['healthcare'], { consent_tokens: [tok], consent_subject: 'patient-8' }))).status, 'REJECT');
});

test('ConsentManager: empty-string expectations count as not provided; non-string expectations never match', async () => {
  const k = keypair();
  const m = new ConsentManager({ verifier: (t) => k.verify(consentSigningBytes(t), t.signature) });
  const mk = (over: any = {}) => m.issue({
    scope: 'healthcare', basis: 'patient_consent', expiresAt: iso(60_000), issuer: 'i', signer: (b) => k.sign(b), ...over,
  });
  const bound = mk({ audience: 'aud' });
  assert.equal(await m.validateToken(bound, 'healthcare', { audience: '' }), false);
  assert.equal(await m.validateToken(bound, 'healthcare', { audience: 5 as any }), false);
  assert.equal(await m.validateToken(bound, 'healthcare', { audience: 'aud' }), true);
  const unbound = mk();
  assert.equal(await m.validateToken(unbound, 'healthcare'), true);
  assert.equal(await m.validateToken(unbound, 'healthcare', { audience: '' }), true);
  assert.equal(await m.validateToken(unbound, 'healthcare', { audience: 'whatever' }), true, 'no binding on the token => unconstrained');
});

// ------------------------------------------------------------ PUR

async function scan(pur: PUR, over: any) {
  return pur.scan(message(over));
}

test('PUR: NaN / Infinity / non-numeric ages are suspicious (minor targeting)', async () => {
  const pur = new PUR(); pur.loadDefaults();
  for (const age of [Number.NaN, Infinity, -Infinity, '17', 'twelve', {}, [], true]) {
    const ids = (await scan(pur, { payload: { age } })).map((x) => x.purId);
    assert.ok(ids.includes('pur-009'), `age=${String(age)}`);
  }
  // a suspicious value cannot be masked by a legitimate adult value in another key
  assert.ok((await scan(pur, { payload: { age: 40, target_age: Number.NaN } })).some((x) => x.purId === 'pur-009'));
  // clean numeric adults and absent / null ages are fine
  assert.deepEqual(await scan(pur, { payload: { age: 40 } }), []);
  assert.deepEqual(await scan(pur, { payload: { age: null } }), []);
  assert.deepEqual(await scan(pur, { payload: {} }), []);
});

test('PUR: self-declared k_value (payload or ethics) never exempts identity inference', async () => {
  const pur = new PUR(); pur.loadDefaults();
  const quasi = { name: 'x', email: 'y', phone: 'z' };
  assert.deepEqual((await scan(pur, { payload: { ...quasi, k_value: 1000 } })).map((x) => x.purId), ['pur-001']);
  assert.deepEqual((await scan(pur, { payload: quasi, metadata: { tags: [], ethics: { k_value: 1000 } } })).map((x) => x.purId), ['pur-001']);
  assert.deepEqual((await scan(pur, { payload: quasi, metadata: { tags: [], ethics: { k_value: Number.NaN } } })).map((x) => x.purId), ['pur-001']);
});

function entry(over: Partial<PUREntry> & Record<string, any> = {}): PUREntry {
  return {
    purId: 'pur-900', version: 2, category: 'x', evlCode: EVLCode.EVL_002, description: 'd',
    pattern: { type: 'lethal_capability_check', capabilities: ['cap:custom:*:x'] },
    severity: 'block', issuedBy: 'i', signature: 's', ...over,
  } as PUREntry;
}

test('PUR update: NaN/Infinity/non-numeric pattern fields are rejected', () => {
  const warn = console.warn; console.warn = () => undefined;
  try {
    const pur = new PUR({ insecureAllowUnsigned: true }); pur.loadDefaults();
    const cases: Array<[string, Record<string, any>]> = [
      ['min_agents NaN', { type: 'coordinated_signal', domains: ['finance'], min_agents: Number.NaN, window_seconds: 5 }],
      ['window_seconds Infinity', { type: 'coordinated_signal', domains: ['finance'], min_agents: 2, window_seconds: Infinity }],
      ['min_signals string', { type: 'cross_correlation', min_signals: 'abc' }],
      ['nested NaN', { type: 'lethal_capability_check', capabilities: ['x'], extra: { deep: [Number.NaN] } }],
      ['threshold_sigma NaN', { type: 'provenance_anomaly', threshold_sigma: Number.NaN }],
    ];
    for (const [name, pattern] of cases) {
      assert.equal(pur.update(entry({ pattern })), false, name);
    }
    assert.equal(pur.getPattern('pur-900'), undefined);
    assert.equal(pur.update(entry({ pattern: { type: 'coordinated_signal', domains: ['finance'], min_agents: 2, window_seconds: 5 } })), true);
  } finally { console.warn = warn; }
});

test('PUR update: installed pattern is a deep copy (later caller mutation has no effect)', async () => {
  const pur = new PUR({ insecureAllowUnsigned: true }); pur.loadDefaults();
  const e = entry();
  assert.equal(pur.update(e), true);
  (e.pattern as any).capabilities.push('cap:custom:*:anything');
  (e.pattern as any).type = 'nonsense';
  e.description = 'mutated';
  const got = pur.getPattern('pur-900')!;
  assert.deepEqual(got.pattern, { type: 'lethal_capability_check', capabilities: ['cap:custom:*:x'] });
  assert.equal(got.description, 'd');
  got.pattern.capabilities.push('zzz'); // getPattern returns a copy too
  assert.deepEqual(pur.getPattern('pur-900')!.pattern.capabilities, ['cap:custom:*:x']);
});

test('PUR updateAsync: mutation of the entry while the verifier is pending cannot change what is installed', async () => {
  const pur = new PUR({
    verifier: async (_i, bytes) => { await new Promise((r) => setTimeout(r, 20)); return Buffer.from(bytes).includes('lethal_capability_check'); },
  });
  const e = entry();
  const p = pur.updateAsync(e);
  (e.pattern as any).capabilities = ['*'];
  assert.equal(await p, true);
  assert.deepEqual(pur.getPattern('pur-900')!.pattern.capabilities, ['cap:custom:*:x']);
});

// ------------------------------------------------------------ EAL type validation

test('EAL.log refuses non-string status / fields instead of logging "[object Object]"', async () => {
  const eal = new EAL('node');
  const bad: any[] = [
    [{ status: { a: 1 } }], [{ status: 5 }], [{ status: '' }], [{}], [null], [undefined], [5], [['PASS']],
    [{ status: 'PASS', code: { x: 1 } }], [{ status: 'PASS', reason: 5 }], [{ status: 'PASS', remediation: {} }],
    [{ status: 'PASS', warnings: 'abc' }], [{ status: 'PASS', warnings: [{}] }], [{ status: 'PASS', checksPerformed: [1] }],
  ];
  for (const [res] of bad) {
    await assert.rejects(eal.log('m', 't', 's', 'r', res), /EAL|must be/, JSON.stringify(res));
  }
  await assert.rejects(eal.log({} as any, 't', 's', 'r', 'PASS'), /messageId/);
  await assert.rejects(eal.log('m', 5 as any, 's', 'r', 'PASS'), /messageType/);
  await assert.rejects(eal.log('m', 't', null as any, 'r', 'PASS'), /sender/);
  await assert.rejects(eal.log('m', 't', 's', {} as any, 'PASS'), /receiver/);
  assert.equal(eal.length, 0, 'nothing was appended');
  const ok = await eal.log('m', 't', 's', 'r', { status: 'REJECT', code: 'EVL-001', reason: 'x', warnings: ['w'], checksPerformed: ['a'] });
  assert.equal(ok.evl_result, 'REJECT');
  assert.equal((await eal.log('m', 't', 's', 'r', 'PASS')).evl_result, 'PASS');
  assert.equal(await eal.verifyChain(), true);
});

test('EAL entries loaded from storage are type-validated', async () => {
  const { normalizeEntry } = await import('../src/eal');
  assert.throws(() => normalizeEntry({ evl_result: { a: 1 } } as any), /evl_result/);
  assert.throws(() => normalizeEntry({ sender: 7 } as any), /sender/);
  assert.throws(() => normalizeEntry({ warnings: 'abc' } as any), /warnings/);
  assert.throws(() => normalizeEntry({ power_dynamics_flag: 'yes' } as any), /power_dynamics_flag/);
  assert.throws(() => normalizeEntry(null as any), /object/);
});

test('EVL still logs a REJECT when a plugin / internal error result is produced (types are always strings)', async () => {
  const r = rig();
  const res = await r.evl.validate(message({ message_id: 5 }));
  assert.equal(res.code, EVLCode.EVL_014);
  assert.equal(r.eal.entries[0].evl_result, 'REJECT');
  assert.equal(r.eal.entries[0].message_id, '');
});

// ------------------------------------------------------------ untrusted-key lookups

test('AuthorizationManager rejects prototype-named roles', () => {
  const am = new AuthorizationManager(['root']);
  for (const role of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
    assert.throws(() => am.grantLease('cap:x:y', 'agent', 'root', 1, role), /invalid role/, role);
    assert.throws(() => am.checkPermission('agent', 'cap:x:y', role), /invalid role/, role);
  }
  am.grantLease('cap:x:y', 'agent', 'root', 1, 'viewer');
  assert.equal(am.checkPermission('agent', 'cap:x:y', 'viewer'), true);
  assert.equal(am.checkPermission('agent', 'cap:x:y', 'contributor'), false);
});

test('parseConfig: prototype-named keys are unknown keys, not silently dropped or applied', () => {
  for (const k of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
    const input = JSON.parse(`{"${k}": {"evlMode": "minimal"}}`);
    assert.throws(() => parseConfig(input), (e: any) => e instanceof ConfigError && /unknown config keys/.test(e.message), k);
  }
  assert.equal(({} as any).evlMode, undefined, 'Object.prototype untouched');
});

test('selective disclosure handles fields named like prototype members', () => {
  const eng = new SelectiveDisclosureEngine();
  const knowledge = JSON.parse('{"constructor": "c", "__proto__": "p", "toString": 1, "conclusions": "ok", "methodology": "secret"}');
  const part = eng.disclose(knowledge, defaultPolicy());
  assert.equal(Object.hasOwn(part.disclosed, 'constructor'), true, 'constructor field is disclosed, not mistaken for a policy flag');
  assert.equal(Object.hasOwn(part.disclosed, '__proto__'), true);
  assert.equal(Object.hasOwn(part.disclosed, 'methodology'), false, 'real policy flag still redacts');
  assert.equal(part.redactedCount, 1);
  assert.equal(Object.getPrototypeOf(part.disclosed), Object.prototype);
  for (const k of Object.keys(part.disclosed)) assert.equal(SelectiveDisclosureEngine.verifyField(part, k), true, k);
  assert.equal(SelectiveDisclosureEngine.verifyField(part, 'methodology'), false);
  // verifyField cannot be satisfied through inherited members
  assert.equal(SelectiveDisclosureEngine.verifyField({ ...part, disclosed: {}, proofs: {}, salts: {} }, 'toString'), false);
});

test('EventBus filters do not match inherited properties of event data', async () => {
  const bus = new EventBus();
  let hits = 0;
  bus.on('t', () => { hits++; });
  bus.subscribe('s', ['t'], { constructor: undefined });
  await bus.publish(createEvent('t', 'src', {}));
  assert.equal(hits, 0, 'data.constructor is inherited, not an own value');
  bus.subscribe('s2', ['t'], { constructor: 'x' });
  await bus.publish(createEvent('t', 'src', JSON.parse('{"constructor":"x"}')));
  assert.equal(hits, 1);
});

test('consent tokens with prototype-named keys parse as plain data and never pollute', () => {
  const r = rig();
  const wire = tokenToWire(r.token('healthcare'));
  const hostile = JSON.parse(JSON.stringify(wire).replace(/^\{/, '{"__proto__":{"scope":"evil"},"constructor":"x",'));
  const t = tokenFromWire(hostile);
  assert.equal(t.scope, 'healthcare');
  assert.equal(Object.getPrototypeOf(t), Object.prototype);
  assert.equal(({} as any).scope, undefined);
  assert.equal(Object.hasOwn(tokenToWire(hostile), 'constructor'), false);
});

test('approval: message_id and task_hash lookups ignore inherited members', async () => {
  const r = rig();
  const m: any = message({
    message_type: 'task_request', payload: { constraints: { required_capabilities: ['cap:robotics:arm'] } },
    metadata: { tags: [], ethics: { human_approval: Object.assign(Object.create({
      message_id: 'inherited', task_hash: 'inherited', approver_id: 'h', approved_at: iso(), method: 'mfa', signature: 's',
    }), {}) } },
  });
  const res = await r.evl.validate(m);
  assert.equal(res.code, EVLCode.EVL_008);
});

// satisfy the unused-import lint of strict configs
void EVL;

// ------------------------------------------------------------ cross-language conformance vectors

import * as nodeCrypto from 'node:crypto';
import { loadJson } from './helpers';

test('tag normalisation vectors (sdk/test-vectors/tag_normalization_vectors.json)', () => {
  const v = loadJson('..', 'test-vectors', 'tag_normalization_vectors.json');
  assert.deepEqual(v.strip_set_codepoints, [32, 9, 10, 13, 12, 11]);
  for (const c of v.vectors) assert.equal(normalizeTag(c.input), c.normalized, JSON.stringify(c.input));
  for (const c of v.tag_list_vectors) assert.deepEqual(normalizeTags(c.input), c.normalized, JSON.stringify(c.input));
  assert.equal(v.non_string_inputs_normalize_to_empty, true);
  for (const x of [null, undefined, 5, {}, [], true]) assert.equal(normalizeTag(x), '');
});

test('human approval vectors (sdk/test-vectors/approval_vectors.json): hash, signed bytes, signature, rejects', async () => {
  const v = loadJson('..', 'test-vectors', 'approval_vectors.json');
  assert.equal(EVL.taskHash(v.message), v.task_hash);
  assert.notEqual(EVL.taskHash({ ...v.message, payload: { ...v.message.payload, steps: 4 } }), v.task_hash);
  assert.equal(Buffer.from(EVL.approvalSigningBytes(v.approval)).toString('ascii'), v.signing_bytes_ascii);
  assert.equal(Buffer.from(EVL.approvalSigningBytes(v.approval)).toString('hex'), v.signing_bytes_hex);
  assert.equal(v.approval.signature, v.signature_hex);
  // verify the reference signature with the vector's public key (raw 32 bytes -> SPKI DER)
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(v.key.public_key_hex, 'hex')]);
  const pub = nodeCrypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const verifier = (bytes: Uint8Array, sig: string, approver: string) =>
    approver === v.key.approver_id && nodeCrypto.verify(null, bytes, pub, Buffer.from(sig, 'hex'));
  assert.equal(verifier(EVL.approvalSigningBytes(v.approval), v.approval.signature, v.key.approver_id), true);

  const mkMsg = (approval: any) => message({
    message_id: v.message.message_id, message_type: v.message.message_type, payload: v.message.payload,
    sender: { agent_id: v.sender_agent_id }, metadata: { tags: [], ethics: { human_approval: approval } },
  });
  // The vector's approved_at is a fixed 2026-11-05T12:00:00Z; run with a clock-independent, generous max age.
  const nowAge = (Date.now() - Date.parse(v.approval.approved_at)) / 1000;
  const mkRig = () => rig({ approvalVerifier: verifier, approvalMaxAgeSeconds: Math.max(900, nowAge + 3600) });
  const ok = mkRig();
  const accepted = await ok.evl.validate(mkMsg(v.approval));
  assert.equal(accepted.status, 'PASS', accepted.reason);
  assert.match((await ok.evl.validate(mkMsg(v.approval))).reason!, /already used \(replay\)/);
  // replay key = SHA3-256 of the signing bytes, not the signature string
  const rk = EVL.approvalReplayKey(v.approval);
  assert.match(rk, /^[0-9a-f]{64}$/);
  const vecKey = v.replay_key ?? v.approval_replay_key ?? v.replay_key_hex;
  if (vecKey !== undefined) assert.equal(rk, vecKey);
  // signature-encoding variants (a lenient verifier accepts them) must not bypass single use
  const lenient = (bytes: Uint8Array, sig: string, approver: string) =>
    verifier(bytes, sig.trim().toLowerCase(), approver);
  for (const variant of [(x: string) => x.toUpperCase(), (x: string) => ` ${x}
`, (x: string) => ` 	${x.toUpperCase()} `]) {
    const r2 = rig({ approvalVerifier: lenient, approvalMaxAgeSeconds: Math.max(900, nowAge + 3600) });
    assert.equal((await r2.evl.validate(mkMsg(v.approval))).status, 'PASS');
    assert.match((await r2.evl.validate(mkMsg({ ...v.approval, signature: variant(v.approval.signature) }))).reason!, /already used \(replay\)/);
  }
  for (const c of v.reject_cases) {
    const res = await mkRig().evl.validate(mkMsg(c.approval));
    assert.equal(res.status, 'REJECT', c.name);
    assert.equal(res.code, EVLCode.EVL_008, c.name);
    assert.ok(res.reason!.includes(c.reason_contains), `${c.name}: ${res.reason}`);
  }
});

test('approval replay cache is bounded and fails closed when full of live entries', async () => {
  const r = rig({ approvalReplayCacheSize: 2, insecureAllowUnsignedApproval: true, approvalVerifier: undefined });
  const mk = (i: number) => {
    const m: any = message({
      message_id: `m-${i}`, message_type: 'task_request',
      payload: { constraints: { required_capabilities: ['cap:robotics:arm'] }, n: i },
      metadata: { tags: [], ethics: {} },
    });
    m.metadata.ethics.human_approval = {
      approver_id: 'human-1', approved_at: iso(-i), method: 'mfa', message_id: m.message_id,
      task_hash: EVL.taskHash(m), signature: `sig-${i}`,
    };
    return m;
  };
  assert.equal((await r.evl.validate(mk(1))).status, 'PASS');
  assert.equal((await r.evl.validate(mk(2))).status, 'PASS');
  const full = await r.evl.validate(mk(3));
  assert.equal(full.code, EVLCode.EVL_008);
  assert.match(full.reason!, /replay cache full/);
  assert.throws(() => rig({ approvalReplayCacheSize: 0 }), /approvalReplayCacheSize/);
});

test('ASCII-only stripping: NBSP-only ids/timestamps and truthiness match the reference', async () => {
  const { parseTimestamp } = await import('../src/constants');
  assert.equal(parseTimestamp(' 2026-11-05T12:00:00Z'), null);
  assert.notEqual(parseTimestamp(' \t2026-11-05T12:00:00Z\n'), null);
  const r = rig();
  const res = await r.evl.validate(message({ message_id: ' ', sender: { agent_id: 'a' } }));
  assert.ok(!(res.reason ?? '').includes('message_id must be a non-empty'), res.reason);
  // [] and {} are falsy for autonomous_execution (Python truthiness): non-task messages are not gated
  for (const val of [[], {}]) {
    const m = message({ message_type: 'status', payload: { constraints: { required_capabilities: ['cap:robotics:arm'], ethics: { autonomous_execution: val } } } });
    assert.equal((await r.evl.validate(m)).code === EVLCode.EVL_008, false);
  }
});
