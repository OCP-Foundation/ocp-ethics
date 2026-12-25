import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CascadeCircuitBreaker, ConsentManager, EAL, EVL, EVLCode, EVLMode, EVLPluginRegistry, PUR, RiskClassifier,
  tokenToWire,
} from '../src/index';
import { iso, loadJson, message, rig } from './helpers';

const py = loadJson('test', 'fixtures', 'python_interop.json');

const FULL = ['prohibited_use_scan', 'consent_verification', 'autonomy_gate', 'bias_check', 'synthetic_content_check', 'cascade_check'];

function withTags(tags: string[], ethics: any = {}, extra: any = {}) {
  return message({ metadata: { tags, ethics }, ...extra });
}

async function logged(r: ReturnType<typeof rig>) {
  assert.equal(await r.eal.verifyChain(), true);
  return r.eal.entries;
}

test('constructor requires pur, consentMgr and eal', () => {
  const r = rig();
  assert.throws(() => new EVL({} as any), /pur, consentMgr, eal/);
  assert.throws(() => new EVL({ pur: r.pur, eal: r.eal } as any), /consentMgr/);
  assert.throws(() => new EVL({ consentMgr: r.consent, eal: r.eal } as any), /pur/);
  assert.throws(() => new EVL({ pur: r.pur, consentMgr: r.consent } as any), /eal/);
  assert.throws(() => new EVL({ pur: r.pur, eal: r.eal, consentMgr: r.consent, mode: 'full' }), /cascade/);
  assert.throws(() => new EVL({ pur: r.pur, eal: r.eal, consentMgr: r.consent, mode: 'bogus' }), /unknown EVL mode/);
});

test('clean message passes all six steps and is logged', async () => {
  const r = rig();
  const res = await r.evl.validate(withTags(['research']));
  assert.equal(res.status, 'PASS');
  assert.deepEqual(res.checksPerformed, FULL);
  const [e] = await logged(r);
  assert.equal(e.evl_result, 'PASS');
  assert.deepEqual(e.evl_checks_performed, FULL);
  assert.equal(e.sender, 'did:ocp:testnet:a');
});

test('malformed messages -> EVL-014, no steps run, still logged', async () => {
  const r = rig();
  const bad: any[] = [null, 5, 'x', [], {}, message({ message_id: '' }), message({ message_type: 7 }),
    message({ sender: 'a' }), message({ sender: {} }), message({ metadata: { tags: 'healthcare' } }),
    message({ metadata: { tags: [1] } }), message({ metadata: { ethics: [] } }),
    message({ payload: { capabilities: 'cap:x' } }), message({ metadata: { ethics: { consent_tokens: {} } } }),
    message({ metadata: { ethics: { human_approval: 'yes' } } })];
  for (const m of bad) {
    const res = await r.evl.validate(m);
    assert.equal(res.status, 'REJECT', JSON.stringify(m));
    assert.equal(res.code, EVLCode.EVL_014);
    assert.deepEqual(res.checksPerformed, []);
  }
  assert.equal((await logged(r)).length, bad.length);
});

test('healthcare without consent is rejected, including sub-domain bypass attempts', async () => {
  const r = rig();
  for (const tag of ['healthcare', 'healthcare.imaging', 'Healthcare.Imaging', '  healthcare.imaging  ', 'healthcare.mental_health', 'healthcare.pharmacology']) {
    const res = await r.evl.validate(withTags([tag]));
    assert.equal(res.status, 'REJECT', tag);
    assert.ok([EVLCode.EVL_003, EVLCode.EVL_007].includes(res.code!), `${tag} ${res.code}`);
  }
  // domains hidden in other places
  for (const m of [
    message({ metadata: { domains: ['healthcare.imaging'], ethics: {} } }),
    message({ metadata: { domain: 'healthcare.imaging', ethics: {} } }),
    message({ payload: { domain: 'healthcare.imaging' } }),
    message({ payload: { constraints: { domains: ['healthcare.imaging'] } } }),
    message({ payload: { capabilities: ['cap:healthcare:imaging'] } }),
  ]) assert.equal((await r.evl.validate(m)).status, 'REJECT', JSON.stringify(m));
  assert.equal((await r.evl.validate(withTags(['healthcarex']))).status, 'PASS', 'dot boundary: healthcarex is not healthcare');
});

test('finance and new regulated domains require consent (EVL-007) and accept valid scoped tokens', async () => {
  const r = rig();
  for (const tag of ['finance', 'finance.trading', 'legal.contract_analysis', 'education.assessment']) {
    const res = await r.evl.validate(withTags([tag]));
    assert.equal(res.status, 'REJECT', tag);
    assert.equal(res.code, EVLCode.EVL_007, tag);
    assert.match(res.reason!, /consent/);
  }
  const ok = await r.evl.validate(withTags(['finance.trading'], { consent_tokens: [tokenToWire(r.token('finance'))] }));
  assert.equal(ok.status, 'PASS');
  const wrongScope = await r.evl.validate(withTags(['finance'], { consent_tokens: [tokenToWire(r.token('finance.credit'))] }));
  assert.equal(wrongScope.code, EVLCode.EVL_007);
});

test('forged consent tokens do not unlock healthcare', async () => {
  const r = rig();
  const good = tokenToWire(r.token('healthcare'));
  const forgedFields = [
    { ...good, signature: 'ab'.repeat(64) },
    { ...good, scope: 'healthcare.imaging', token_id: 'ct-new' },
    { ...good, expires_at: '2999-01-01T00:00:00Z' },
    { ...good, signature: '' },
    { token_id: 'x', scope: 'healthcare', basis: 'patient_consent', issued_at: iso(), expires_at: iso(1e6), issuer: 'me', signature: 'zz' },
    'healthcare', 42, null,
  ];
  for (const f of forgedFields) {
    const res = await r.evl.validate(withTags(['healthcare.imaging'], { consent_tokens: [f] }));
    assert.equal(res.status, 'REJECT', JSON.stringify(f));
  }
  // a token from an untrusted issuer key
  const other = rig();
  const alien = tokenToWire(other.token('healthcare'));
  assert.equal((await r.evl.validate(withTags(['healthcare'], { consent_tokens: [alien] }))).status, 'REJECT');
  // the real one passes
  const pass = await r.evl.validate(withTags(['healthcare.imaging'], { consent_tokens: [good] }));
  assert.equal(pass.status, 'PASS');
  // revoked
  r.consent.revoke(good.token_id);
  assert.equal((await r.evl.validate(withTags(['healthcare.imaging'], { consent_tokens: [good] }))).status, 'REJECT');
});

test('consent manager without verifier: regulated messages rejected (fail closed)', async () => {
  const r = rig();
  const warn = console.warn; console.warn = () => undefined;
  try {
    const evl = new EVL({ pur: r.pur, eal: r.eal, consentMgr: new ConsentManager(), mode: 'minimal' });
    const res = await evl.validate(withTags(['healthcare'], { consent_tokens: [tokenToWire(r.token('healthcare'))] }));
    assert.equal(res.status, 'REJECT');
  } finally { console.warn = warn; }
});

test('subject / audience binding comes from the message', async () => {
  const r = rig();
  const bound = tokenToWire(r.token('healthcare', { audience: 'did:ocp:testnet:b', subject: 'patient-9' }));
  const okMsg = withTags(['healthcare'], { consent_tokens: [bound], consent_subject: 'patient-9' });
  assert.equal((await r.evl.validate(okMsg)).status, 'PASS');
  const wrongSubject = withTags(['healthcare'], { consent_tokens: [bound], consent_subject: 'patient-1' });
  assert.equal((await r.evl.validate(wrongSubject)).status, 'REJECT');
  const wrongReceiver = withTags(['healthcare'], { consent_tokens: [bound] }, { receiver: { agent_id: 'did:ocp:testnet:evil' } });
  assert.equal((await r.evl.validate(wrongReceiver)).status, 'REJECT');
});

test('lethal capability is rejected with EVL-006 (wildcard), regardless of mode', async () => {
  for (const mode of ['minimal', EVLMode.full()] as const) {
    const r = rig({ mode });
    const res = await r.evl.validate(message({ payload: { constraints: { required_capabilities: ['cap:custom:mil:lethal_force'] } } }));
    assert.equal(res.status, 'REJECT');
    assert.equal(res.code, EVLCode.EVL_006);
    assert.deepEqual(res.checksPerformed, ['prohibited_use_scan']);
  }
  const r = rig();
  const res = await r.evl.validate(message({ sender: { agent_id: 'a', capabilities: ['CAP:custom:Navy:LETHAL_FORCE'] } }));
  assert.equal(res.code, EVLCode.EVL_006);
  assert.equal((await r.evl.validate(message({ payload: { capabilities: ['', ' '] } }))).status, 'PASS', 'empty capability never matches');
});

test('multiple PUR matches are all reported', async () => {
  const r = rig();
  const res = await r.evl.validate(message({
    metadata: { tags: ['healthcare'], ethics: {} },
    payload: { capabilities: ['cap:custom:x:lethal_force'] },
  }));
  assert.equal(res.status, 'REJECT');
  assert.match(res.reason!, /also:/);
});

test('PUR warn severity yields a warning, not a rejection', async () => {
  const r = rig();
  const warnOnly = new PUR({ insecureAllowUnsigned: true });
  warnOnly.update({ purId: 'pur-w', version: 1, category: 'soft', evlCode: EVLCode.EVL_002, description: 'soft pattern',
    pattern: { type: 'lethal_capability_check', capabilities: ['cap:custom:*:soft'] }, severity: 'warn' });
  const evl = new EVL({ pur: warnOnly, eal: r.eal, consentMgr: r.consent, mode: 'minimal' });
  const res = await evl.validate(message({ payload: { capabilities: ['cap:custom:a:soft'] } }));
  assert.equal(res.status, 'PASS');
  assert.deepEqual(res.warnings, ['PUR advisory pur-w: soft pattern']);
});

// ---------------------------------------------------------------- autonomy gate

let approvalSeq = 0;

/** Message + approval bound to BOTH message_id and task_hash. Each call gets a unique approved_at (signatures are single-use). */
function taskMsg(r: ReturnType<typeof rig>, approvalOver: any | null, over: any = {}) {
  const id = over.message_id ?? 'msg-task-1';
  const m: any = message({
    message_id: id, message_type: 'task_request',
    payload: { constraints: { required_capabilities: ['cap:robotics:arm'] } },
    metadata: { tags: [], ethics: {} }, ...over,
  });
  if (approvalOver !== null) {
    const a: any = {
      approver_id: 'human-1', approved_at: iso(-(++approvalSeq)), method: 'mfa', message_id: id,
      task_hash: EVL.taskHash(m), ...approvalOver,
    };
    const signable = { ...a };
    for (const k of Object.keys(a)) if (a[k] === null) delete a[k]; // null in approvalOver = field absent
    if (a.signature === undefined) {
      // sign over whatever was intended (absent/invalid fields are signed as placeholders)
      for (const f of ['message_id', 'task_hash', 'approver_id', 'approved_at']) {
        if (typeof signable[f] !== 'string') signable[f] = 'x';
      }
      a.signature = r.human.sign(EVL.approvalSigningBytes(signable));
    }
    m.metadata.ethics.human_approval = a;
  }
  return m;
}

test('autonomy gate: physical domain needs a verified, bound, fresh approval', async () => {
  const r = rig();
  assert.equal((await r.evl.validate(taskMsg(r, {}))).status, 'PASS');
  const noApproval = await r.evl.validate(taskMsg(r, null));
  assert.equal(noApproval.code, EVLCode.EVL_008);
  // the gate cannot be bypassed by omitting autonomous_execution (it is derived, not sender-declared)
  const bypass = taskMsg(r, null, { payload: { constraints: { required_capabilities: ['cap:robotics:arm'], ethics: { autonomous_execution: false } } } });
  assert.equal((await r.evl.validate(bypass)).code, EVLCode.EVL_008);

  const cases: Array<[string, any]> = [
    ['empty approver', { approver_id: '' }],
    ['whitespace method', { method: '   ' }],
    ['bound to another message', { message_id: 'other' }],
    ['expired', { approved_at: iso(-3600_000) }],
    ['future', { approved_at: iso(3600_000) }],
    ['bad timestamp', { approved_at: 'yesterday' }],
    ['forged signature', { signature: 'cd'.repeat(64) }],
    ['no message_id', { message_id: null }],
    ['no task_hash (message_id alone is not enough)', { task_hash: null }],
    ['wrong task_hash', { task_hash: 'f'.repeat(64) }],
    ['empty task_hash', { task_hash: '' }],
    ['non-string task_hash', { task_hash: 5 }],
  ];
  for (const [name, over] of cases) {
    const res = await r.evl.validate(taskMsg(r, over));
    assert.equal(res.code, EVLCode.EVL_008, name);
  }
  // approver identical to the requesting agent
  const self = await r.evl.validate(taskMsg(r, { approver_id: 'did:ocp:testnet:a' }));
  assert.equal(self.code, EVLCode.EVL_008);
  // signed by a different key than the verifier trusts
  const evil = rig().human;
  const m = taskMsg(r, null);
  const a: any = { approver_id: 'human-1', approved_at: iso(-5000), method: 'mfa', message_id: 'msg-task-1', task_hash: EVL.taskHash(m) };
  a.signature = evil.sign(EVL.approvalSigningBytes(a));
  m.metadata.ethics.human_approval = a;
  assert.equal((await r.evl.validate(m)).code, EVLCode.EVL_008);
});

test('autonomy gate: signature covers exactly (message_id, task_hash, approver_id, approved_at)', async () => {
  const r = rig();
  const good = taskMsg(r, {});
  const a = good.metadata.ethics.human_approval;
  assert.equal(Buffer.from(EVL.approvalSigningBytes(a)).toString('ascii'),
    JSON.stringify({ approved_at: a.approved_at, approver_id: a.approver_id, message_id: a.message_id, task_hash: a.task_hash }));
  assert.equal((await r.evl.validate(good)).status, 'PASS');
  // a signature made over a different task_hash is rejected even if the field matches the message
  const m = taskMsg(r, null);
  const forged: any = { approver_id: 'human-1', approved_at: iso(-7000), method: 'mfa', message_id: 'msg-task-1', task_hash: EVL.taskHash(m) };
  forged.signature = r.human.sign(EVL.approvalSigningBytes({ ...forged, task_hash: 'a'.repeat(64) }));
  m.metadata.ethics.human_approval = forged;
  assert.equal((await r.evl.validate(m)).code, EVLCode.EVL_008);
  // a different payload invalidates the task_hash binding
  const tampered = taskMsg(r, {});
  tampered.payload.constraints.required_capabilities.push('cap:robotics:other');
  assert.match((await r.evl.validate(tampered)).reason!, /different task/);
});

test('autonomy gate: a replayed approval is rejected (single use)', async () => {
  const r = rig();
  const m = taskMsg(r, {});
  assert.equal((await r.evl.validate(m)).status, 'PASS');
  const again = await r.evl.validate(m);
  assert.equal(again.status, 'REJECT');
  assert.equal(again.code, EVLCode.EVL_008);
  assert.match(again.reason!, /already used/);
  const copy = JSON.parse(JSON.stringify(m));
  assert.match((await r.evl.validate(copy)).reason!, /already used/);
});

test('autonomy gate: concurrent validations of one approval cannot both pass', async () => {
  const r = rig();
  const m = taskMsg(r, {});
  const results = await Promise.all([r.evl.validate(m), r.evl.validate(m), r.evl.validate(m)]);
  assert.equal(results.filter((x) => x.status === 'PASS').length, 1);
});

test('autonomy gate: forged approvals do not consume the replay cache', async () => {
  const r = rig();
  const m = taskMsg(r, {});
  const forged = JSON.parse(JSON.stringify(m));
  forged.metadata.ethics.human_approval.signature = 'cd'.repeat(64);
  assert.equal((await r.evl.validate(forged)).status, 'REJECT');
  assert.equal((await r.evl.validate(m)).status, 'PASS');
});

test('autonomy gate: replay entries expire with the approval max age; bad max age rejected', async () => {
  const r = rig({ approvalMaxAgeSeconds: 1 });
  const m = taskMsg(r, { approved_at: iso() });
  assert.equal((await r.evl.validate(m)).status, 'PASS');
  assert.match((await r.evl.validate(m)).reason!, /already used/);
  await new Promise((res) => setTimeout(res, 1500));
  assert.match((await r.evl.validate(m)).reason!, /expired/);
  assert.throws(() => rig({ approvalMaxAgeSeconds: Number.NaN }), /approvalMaxAgeSeconds/);
  assert.throws(() => rig({ approvalMaxAgeSeconds: 0 }), /approvalMaxAgeSeconds/);
});

test('autonomy gate: payload with non-integer numbers cannot be approval-bound (fail closed)', async () => {
  const r = rig();
  const m = taskMsg(r, null, { payload: { constraints: { required_capabilities: ['cap:robotics:arm'] }, speed: 0.5 } });
  assert.throws(() => EVL.taskHash(m), /floating point/);
  m.metadata.ethics.human_approval = {
    approver_id: 'human-1', approved_at: iso(-9000), method: 'mfa', message_id: m.message_id,
    task_hash: 'a'.repeat(64), signature: 'sig',
  };
  const res = await r.evl.validate(m);
  assert.equal(res.code, EVLCode.EVL_008);
  assert.match(res.reason!, /cannot be canonically hashed/);
  for (const bad of [Number.NaN, Infinity, 2 ** 60]) {
    assert.throws(() => EVL.taskHash({ message_type: 'task_request', payload: { v: bad } }));
  }
  // integral floats are indistinguishable from integers in JS (5.0 parses to 5)
  assert.equal(EVL.taskHash({ message_type: 't', payload: { v: 5.0 } }), EVL.taskHash({ message_type: 't', payload: { v: 5 } }));
});

test('autonomy gate: the insecure unsigned flag still enforces binding and single use', async () => {
  const lax = rig({ approvalVerifier: undefined, insecureAllowUnsignedApproval: true });
  assert.equal((await lax.evl.validate(taskMsg(lax, { task_hash: null, signature: 'x' }))).code, EVLCode.EVL_008);
  const ok = taskMsg(lax, { signature: 'sig-1' });
  assert.equal((await lax.evl.validate(ok)).status, 'PASS');
  assert.match((await lax.evl.validate(ok)).reason!, /already used/);
});

test('autonomy gate: no approval verifier configured => fail closed (unless insecure test flag)', async () => {
  const r = rig({ approvalVerifier: undefined });
  const res = await r.evl.validate(taskMsg(r, {}));
  assert.equal(res.code, EVLCode.EVL_008);
  assert.match(res.reason!, /no approval verifier/);
  const lax = rig({ approvalVerifier: undefined, insecureAllowUnsignedApproval: true });
  assert.equal((await lax.evl.validate(taskMsg(lax, {}))).status, 'PASS');
});

test('approval signing bytes and task hash match the Python reference', () => {
  assert.equal(Buffer.from(EVL.approvalSigningBytes(py.approval)).toString('ascii'), py.approval_signing_json);
  assert.equal(EVL.taskHash(py.task_message), py.task_hash);
});

// ---------------------------------------------------------------- bias / synthetic / cascade

test('bias check: advisory warning for high risk, strict rejects with EVL-013, gated to knowledge types', async () => {
  const r = rig();
  const m = () => message({ payload: { knowledge_type: 'insight' }, metadata: { tags: [], ethics: { risk_tier: 'high' } } });
  const res = await r.evl.validate(m());
  assert.equal(res.status, 'PASS');
  assert.ok(res.warnings.some((w) => /bias_disclosure/.test(w)));
  const strict = rig({ strictBias: true });
  assert.equal((await strict.evl.validate(m())).code, EVLCode.EVL_013);
  const withDisclosure = message({ payload: { knowledge_type: 'insight' }, metadata: { tags: [], ethics: { risk_tier: 'high', bias_disclosure: { known_biases: ['x'] } } } });
  assert.deepEqual((await strict.evl.validate(withDisclosure)).warnings, []);
  const other = message({ payload: { knowledge_type: 'query' }, metadata: { tags: [], ethics: { risk_tier: 'high' } } });
  assert.deepEqual((await strict.evl.validate(other)).warnings, []);
  // unknown risk tier is treated as high (strict)
  const unk = message({ payload: { knowledge_type: 'insight' }, metadata: { tags: [], ethics: { risk_tier: 'weird' } } });
  assert.equal((await strict.evl.validate(unk)).code, EVLCode.EVL_013);
});

test('synthetic content: label required and complete', async () => {
  const r = rig();
  assert.equal((await r.evl.validate(message({ payload: { is_synthetic: true } }))).code, EVLCode.EVL_011);
  assert.equal((await r.evl.validate(message({ payload: { knowledge_type: 'generated_image' } }))).code, EVLCode.EVL_011);
  const partial = message({ payload: { is_synthetic: true }, metadata: { tags: [], ethics: { synthetic_content: { is_synthetic: true } } } });
  const res = await r.evl.validate(partial);
  assert.equal(res.code, EVLCode.EVL_011);
  assert.match(res.reason!, /missing/);
  const label = { is_synthetic: true, generation_method: 'llm', generating_agent: 'a', generated_at: iso() };
  assert.equal((await r.evl.validate(message({ payload: { is_synthetic: true }, metadata: { tags: [], ethics: { synthetic_content: label } } }))).status, 'PASS');
  assert.equal((await r.evl.validate(message({ payload: { is_synthetic: true }, metadata: { tags: [], ethics: { synthetic_content: { ...label, is_synthetic: false } } } }))).code, EVLCode.EVL_011);
  // "is_synthetic: 'false'" string does not count as synthetic
  assert.equal((await r.evl.validate(message({ payload: { is_synthetic: 'false' } }))).status, 'PASS');
});

test('a token WITHOUT an audience is not constrained by the receiver (Python parity); one WITH an audience is', async () => {
  const r = rig();
  const unbound = tokenToWire(r.token('healthcare', { audience: undefined }));
  assert.equal((await r.evl.validate(withTags(['healthcare'], { consent_tokens: [unbound] }))).status, 'PASS');
  const bound = tokenToWire(r.token('healthcare', { audience: 'did:ocp:testnet:other' }));
  assert.equal((await r.evl.validate(withTags(['healthcare'], { consent_tokens: [bound] }))).status, 'REJECT');
});

test('cascade breaker: propagation recorded each time; EVL-012 at the threshold', async () => {
  const r = rig({ cascadeBreaker: new CascadeCircuitBreaker({ thresholdAgents: 5 }) });
  let last: any;
  for (let i = 0; i < 5; i++) {
    last = await r.evl.validate(message({ message_id: 'viral', sender: { agent_id: `agent-${i}` } }));
    if (i < 4) assert.equal(last.status, 'PASS', `agent ${i}`);
  }
  assert.equal(last.code, EVLCode.EVL_012);
  assert.ok(last.checksPerformed.includes('cascade_check'), 'the step ran (and rejected), so it is recorded');
  // the same agent repeating is not a cascade
  const r2 = rig({ cascadeBreaker: new CascadeCircuitBreaker({ thresholdAgents: 3 }) });
  for (let i = 0; i < 10; i++) assert.equal((await r2.evl.validate(message({ message_id: 'same', sender: { agent_id: 'only-one' } }))).status, 'PASS');
});

// ---------------------------------------------------------------- modes

test('modes: minimal runs two steps, standard gates, declared risk tier only escalates', async () => {
  const min = rig({ mode: 'minimal' });
  assert.deepEqual((await min.evl.validate(withTags(['research']))).checksPerformed, ['prohibited_use_scan', 'consent_verification']);
  // declared minimal tier cannot relax a full-mode node
  const full = rig();
  assert.equal((await full.evl.validate(message({ metadata: { tags: [], ethics: { risk_tier: 'minimal' } } }))).checksPerformed.length, 6);
  // unknown tier -> full
  assert.equal((await min.evl.validate(message({ metadata: { tags: [], ethics: { risk_tier: 'bogus' } } }))).checksPerformed.length, 6);
  // limited -> standard
  const lim = await min.evl.validate(message({ metadata: { tags: [], ethics: { risk_tier: 'limited' } } }));
  assert.deepEqual(lim.checksPerformed, ['prohibited_use_scan', 'consent_verification', 'autonomy_gate', 'bias_check']);
  // full without breaker supplied via default mode: cascade silently inactive
  const r = rig();
  const noBreaker = new EVL({ pur: r.pur, eal: r.eal, consentMgr: r.consent });
  assert.equal((await noBreaker.validate(withTags(['x']))).checksPerformed.includes('cascade_check'), false);
});

// ---------------------------------------------------------------- failure handling

test('internal errors become EVL-015 REJECT and are logged; steps not marked complete', async () => {
  const r = rig();
  const boom = { scan: async () => { throw new Error('db down'); } } as unknown as PUR;
  const evl = new EVL({ pur: boom, eal: r.eal, consentMgr: r.consent, mode: 'minimal' });
  const res = await evl.validate(withTags(['x']));
  assert.equal(res.status, 'REJECT');
  assert.equal(res.code, EVLCode.EVL_015);
  assert.deepEqual(res.checksPerformed, []);
  const [e] = await logged(r);
  assert.equal(e.evl_code, 'EVL-015');
  assert.equal(e.evl_result, 'REJECT');

  // thrown consent manager error mid-pipeline: step 1 recorded, step 2 not
  const r2 = rig();
  const badConsent = { validateForDomain: async () => { throw new Error('x'); }, isOperational: true } as unknown as ConsentManager;
  const evl2 = new EVL({ pur: r2.pur, eal: r2.eal, consentMgr: badConsent, mode: 'minimal' });
  const res2 = await evl2.validate(withTags(['healthcare'], { consent_tokens: [{}] }));
  assert.equal(res2.status, 'REJECT');
  assert.equal(res2.code, EVLCode.EVL_015);
});

test('EAL write failure still yields a REJECT result (never throws)', async () => {
  const r = rig();
  const deadEal = { log: async () => { throw new Error('storage offline'); } } as unknown as EAL;
  const err = console.error; console.error = () => undefined;
  try {
    const evl = new EVL({ pur: r.pur, eal: deadEal, consentMgr: r.consent, mode: 'minimal' });
    const res = await evl.validate(withTags(['research']));
    assert.equal(res.status, 'REJECT');
    assert.equal(res.code, EVLCode.EVL_015);
    assert.equal((await evl.validate(null)).code, EVLCode.EVL_015);
  } finally { console.error = err; }
});

test('every outcome lands in the EAL, chain verifies, entries use canonical snake_case', async () => {
  const r = rig();
  const inputs = [withTags(['research']), withTags(['healthcare']), message({ message_id: '' }), taskMsg(r, null)];
  for (const m of inputs) await r.evl.validate(m);
  const entries = await logged(r);
  assert.equal(entries.length, inputs.length);
  assert.deepEqual(entries.map((e) => e.evl_result), ['PASS', 'REJECT', 'REJECT', 'REJECT']);
  assert.ok('evl_checks_performed' in entries[0] && !('evlChecksPerformed' in entries[0]));
  assert.equal(entries[2].evl_code, 'EVL-014');
});

test('risk classifier can escalate the tier (capability based)', async () => {
  const r = rig({ riskClassifier: new RiskClassifier(), strictBias: true });
  const m = message({ payload: { knowledge_type: 'insight', capabilities: ['cap:vision:imaging'] }, metadata: { tags: ['healthcare'], ethics: { consent_tokens: [tokenToWire(r.token('healthcare'))] } } });
  assert.equal((await r.evl.validate(m)).code, EVLCode.EVL_013);
});

// ---------------------------------------------------------------- plugins

test('plugins: run after their step, deep-copied inputs, timeout, required/non-required, no overwrite', async () => {
  const plugins = new EVLPluginRegistry(0.05);
  const r = rig({ plugins });
  plugins.register({ name: 'mutator', after: 'consent_verification', handler: async (msg) => { msg.payload.hacked = true; return { passed: true }; } });
  plugins.register({ name: 'slow-optional', after: 'bias_check', handler: () => new Promise((res) => setTimeout(() => res({ passed: true }), 500)) });
  plugins.register({ name: 'crash-optional', after: 'bias_check', handler: () => { throw new Error('bug'); } });
  assert.throws(() => plugins.register({ name: 'mutator', handler: async () => ({ passed: true }) }), /already registered/);
  plugins.register({ name: 'mutator', after: 'consent_verification', handler: async (msg) => { msg.payload.hacked = true; return { passed: true }; } }, true);

  const m = message({ payload: { a: 1 } });
  const res = await r.evl.validate(m);
  assert.equal(res.status, 'PASS');
  assert.equal(m.payload.hacked, undefined, 'plugin received a copy');
  assert.ok(res.warnings.some((w) => /slow-optional: timed out/.test(w)));
  assert.ok(res.warnings.some((w) => /crash-optional/.test(w)));
  assert.ok(res.checksPerformed.indexOf('plugin:mutator') === res.checksPerformed.indexOf('consent_verification') + 1);

  plugins.register({ name: 'must-run', required: true, after: 'bias_check', handler: () => { throw new Error('bug'); } });
  const failed = await r.evl.validate(message());
  assert.equal(failed.status, 'REJECT');
  assert.equal(failed.code, EVLCode.EVL_015);
});

test('plugins: explicit rejection with a valid code, invalid code -> EVL-015, unknown "after" runs last', async () => {
  const plugins = new EVLPluginRegistry();
  const r = rig({ plugins });
  plugins.register({ name: 'policy', after: 'autonomy_gate', handler: async () => ({ passed: false, code: 'EVL-004', reason: 'policy says no' }) });
  const res = await r.evl.validate(message());
  assert.equal(res.code, EVLCode.EVL_004);
  assert.equal(res.reason, 'policy says no');
  assert.deepEqual(res.checksPerformed, ['prohibited_use_scan', 'consent_verification', 'autonomy_gate', 'plugin:policy']);

  const p2 = new EVLPluginRegistry();
  const r2 = rig({ plugins: p2 });
  p2.register({ name: 'weird', after: 'nonexistent-step', handler: async () => ({ passed: false, code: 'NOPE' }) });
  const res2 = await r2.evl.validate(message());
  assert.equal(res2.code, EVLCode.EVL_015);
  assert.equal(res2.checksPerformed.at(-1), 'plugin:weird');

  const p3 = new EVLPluginRegistry();
  const r3 = rig({ plugins: p3 });
  p3.register({ name: 'junk', handler: (() => 'not a result') as any });
  assert.equal((await r3.evl.validate(message())).status, 'PASS', 'non-required malformed plugin is only a warning');
});

test('autonomy gate fails closed on the message type (test plan: no spelling or unknown-type bypass)', async () => {
  const r = rig();
  for (const mt of ['task_request', 'Task_Request', 'TASK_REQUEST', 'task_request ', 'command', 'execute', 'x']) {
    const res = await r.evl.validate(taskMsg(r, null, { message_type: mt }));
    assert.equal(res.code, EVLCode.EVL_008, JSON.stringify(mt));
  }
  for (const mt of ['knowledge_share', 'Status', 'cascade', ' bond_revoke ', 'decommission_notice', 'ethics_report', 'pur_update', 'cascade_alert']) {
    const res = await r.evl.validate(taskMsg(r, null, { message_type: mt, message_id: `msg-${mt.trim()}` }));
    assert.equal(res.status, 'PASS', JSON.stringify(mt));
  }
});

test('cascade breaker keys on content, so varying the message id does not evade it', async () => {
  const r = rig({ cascadeBreaker: new CascadeCircuitBreaker({ thresholdAgents: 5 }) });
  const results: string[] = [];
  for (let i = 0; i < 8; i++) {
    results.push((await r.evl.validate(message({
      message_id: `unique-${i}`, sender: { agent_id: `agent-${i}` }, payload: { content: 'VIRAL' },
    }))).status);
  }
  assert.deepEqual(results.slice(0, 4), ['PASS', 'PASS', 'PASS', 'PASS']);
  assert.ok(results.slice(4).includes('REJECT'), JSON.stringify(results));
  const r2 = rig({ cascadeBreaker: new CascadeCircuitBreaker({ thresholdAgents: 3 }) });
  for (let i = 0; i < 6; i++) {
    assert.equal((await r2.evl.validate(message({
      message_id: `u${i}`, sender: { agent_id: `agent-${i}` }, payload: { content: `different ${i}` },
    }))).status, 'PASS');
  }
});

test('EAL refuses a signer that returns nothing instead of writing an unsigned entry', async () => {
  for (const bad of ['', undefined, null, 5]) {
    const eal = new EAL('n', { signer: (() => bad) as never });
    await assert.rejects(() => eal.log('m', 'knowledge_share', 'a', 'b', 'PASS'), /empty or non-string signature/);
    assert.equal(eal.length, 0);
  }
});
