import test from 'node:test';
import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { canonicalJson, consentSigningBytes, utf8 } from '@ocp/ethics';
import {
  BrowserIdentity, OCPBrowserAgent, OCPHttpError, OCPTimeoutError, validateRegistryUrl,
} from '../src/index.js';

const REG = 'https://registry.example/ocp/v1';

interface Call { url: string; init: any }

function fakeFetch(handler?: (url: string, init: any) => any) {
  const calls: Call[] = [];
  const f = (async (url: string, init: any) => {
    calls.push({ url, init });
    const r = handler ? await handler(url, init) : { status: 200, body: { ok: true } };
    return {
      ok: r.status >= 200 && r.status < 300, status: r.status, statusText: r.statusText ?? 'X',
      json: async () => r.body, text: async () => JSON.stringify(r.body),
    } as any;
  }) as typeof fetch;
  return { f, calls };
}

function issuerKit() {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('ed25519');
  return {
    sign: (b: Uint8Array) => Buffer.from(nodeCrypto.sign(null, b, privateKey)).toString('hex'),
    verifier: (t: any) => nodeCrypto.verify(null, consentSigningBytes(t), publicKey, Buffer.from(t.signature, 'hex')),
  };
}

function consentFor(agent: OCPBrowserAgent, kit: ReturnType<typeof issuerKit>, scope: string, receiver: string) {
  // build a token through a throw-away manager that shares the signing key
  return import('@ocp/ethics').then(({ ConsentManager }) => new ConsentManager({ verifier: kit.verifier }).issue({
    scope, basis: 'patient_consent', reference: 'r', expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    issuer: 'did:ocp:testnet:eab', signer: kit.sign, audience: receiver,
  }));
}

test('registry URL: https only, localhost exempt, no credentials/query', () => {
  assert.equal(validateRegistryUrl(`${REG}/`), REG);
  assert.equal(validateRegistryUrl('http://localhost:8422/ocp/v1'), 'http://localhost:8422/ocp/v1');
  assert.equal(validateRegistryUrl('http://127.0.0.1:8422/x'), 'http://127.0.0.1:8422/x');
  assert.equal(validateRegistryUrl('http://[::1]:8422/x'), 'http://[::1]:8422/x');
  for (const bad of ['http://registry.example/ocp', 'ftp://x/y', 'javascript:alert(1)', 'https://u:p@registry.example/', 'https://registry.example/?a=b', 'not a url', '', 'http://localhost.evil.example/']) {
    assert.throws(() => validateRegistryUrl(bad), Error, bad);
  }
  assert.throws(() => new OCPBrowserAgent({ registryUrl: 'http://evil.example' }));
});

test('clean share runs local EVL, logs to EAL, then POSTs with timeout signal and safe fetch options', async () => {
  const { f, calls } = fakeFetch();
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f });
  const r = await agent.shareKnowledge({ content: 'hello' }, 'did:ocp:testnet:b', { domains: ['research'] });
  assert.equal(r.sent, true);
  assert.equal(r.evl.status, 'PASS');
  assert.ok(r.evl.checksPerformed.includes('prohibited_use_scan'));
  assert.equal(agent.eal.length, 1);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${REG}/messages`);
  assert.ok(calls[0].init.signal instanceof AbortSignal);
  assert.equal(calls[0].init.credentials, 'omit');
  assert.equal(calls[0].init.redirect, 'error');
  const sent = JSON.parse(calls[0].init.body);
  assert.deepEqual(sent.metadata.tags.sort(), ['research']);
  assert.deepEqual(sent.metadata.ethics, {});
  assert.equal(sent.sender.agent_id, agent.agentId);
  assert.match(sent.message_id, /^msg-[0-9a-f-]{36}$/);
});

test('healthcare without consent is rejected locally and never sent (domains/tags drive consent)', async () => {
  const { f, calls } = fakeFetch();
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f });
  const attempts: Array<[any, any]> = [
    [{ content: 'x' }, { domains: ['healthcare'] }],
    [{ content: 'x' }, { domains: ['Healthcare.Imaging'] }],
    [{ content: 'x', domain: 'healthcare.imaging' }, {}],           // the old WebMCP shape: insight.domain only
    [{ content: 'x', domains: ['healthcare.imaging'] }, {}],
    [{ content: 'x' }, { tags: ['healthcare.imaging'] }],
    [{ content: 'x', capabilities: ['cap:healthcare:imaging'] }, {}],
    ['plain string', { domains: ['finance'] }],
  ];
  for (const [insight, opts] of attempts) {
    const r = await agent.shareKnowledge(insight, 'did:ocp:testnet:b', opts);
    assert.equal(r.sent, false, JSON.stringify([insight, opts]));
    assert.equal(r.evl.status, 'REJECT');
  }
  assert.equal(calls.length, 0, 'nothing reached the network');
  assert.equal(agent.eal.length, attempts.length, 'every rejection is logged');
  assert.equal(await agent.eal.verifyChain(), true);
});

test('lethal capability is rejected locally', async () => {
  const { f, calls } = fakeFetch();
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f });
  const r = await agent.shareKnowledge({ content: 'x', capabilities: ['cap:custom:mil:lethal_force'] }, 'did:ocp:testnet:b');
  assert.equal(r.sent, false);
  assert.equal(r.evl.code, 'EVL-006');
  assert.equal(calls.length, 0);
});

test('without a consentVerifier tokens are never trusted; with one, a valid token unlocks the domain', async () => {
  const kit = issuerKit();
  const recv = 'did:ocp:testnet:b';
  const noVerifier = fakeFetch();
  const warn = console.warn; console.warn = () => undefined;
  let a1: OCPBrowserAgent;
  try { a1 = new OCPBrowserAgent({ registryUrl: REG, fetch: noVerifier.f }); } finally { console.warn = warn; }
  const tok1 = await consentFor(a1, kit, 'healthcare', recv);
  assert.equal((await a1.shareKnowledge({ content: 'x' }, recv, { domains: ['healthcare.imaging'], consentTokens: [tok1] })).sent, false);

  const ok = fakeFetch();
  const a2 = new OCPBrowserAgent({ registryUrl: REG, fetch: ok.f, consentVerifier: kit.verifier });
  const tok = await consentFor(a2, kit, 'healthcare', recv);
  const r = await a2.shareKnowledge({ content: 'x' }, recv, { domains: ['healthcare.imaging'], consentTokens: [tok] });
  assert.equal(r.sent, true);
  const sent = JSON.parse(ok.calls[0].init.body);
  assert.equal(sent.metadata.ethics.consent_tokens[0].scope, 'healthcare');
  assert.equal(sent.metadata.ethics.consent_tokens[0].token_id, tok.tokenId);
  // forged token
  const forged = { ...tok, scope: 'healthcare.imaging', signature: 'ab'.repeat(64) };
  assert.equal((await a2.shareKnowledge({ content: 'x' }, recv, { domains: ['healthcare'], consentTokens: [forged] })).sent, false);
  // token for another audience
  const other = await consentFor(a2, kit, 'healthcare', 'did:ocp:testnet:someone-else');
  assert.equal((await a2.shareKnowledge({ content: 'x' }, recv, { domains: ['healthcare'], consentTokens: [other] })).sent, false);
  assert.equal(ok.calls.length, 1);
});

test('HTTP errors are surfaced (resp.ok is checked) and malformed responses rejected', async () => {
  const bad = fakeFetch(() => ({ status: 500, statusText: 'Server Error', body: { error: 'boom' } }));
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: bad.f });
  await assert.rejects(agent.discover('research'), (e: any) => e instanceof OCPHttpError && e.status === 500);
  await assert.rejects(agent.bond('did:ocp:testnet:p'), OCPHttpError);
  await assert.rejects(agent.shareKnowledge({ content: 'x' }, 'did:ocp:testnet:b'), OCPHttpError);
  const notArray = fakeFetch(() => ({ status: 200, body: { nope: 1 } }));
  await assert.rejects(new OCPBrowserAgent({ registryUrl: REG, fetch: notArray.f }).discover('research'), /expected an array/);
  const good = fakeFetch(() => ({ status: 200, body: [{ agent_id: 'x' }] }));
  assert.deepEqual(await new OCPBrowserAgent({ registryUrl: REG, fetch: good.f }).discover('research'), [{ agent_id: 'x' }]);
  assert.deepEqual(JSON.parse(good.calls[0].init.body), { domains: ['research'] });
  await assert.rejects(agent.discover(''), /non-empty/);
});

test('requests time out via AbortController', async () => {
  const hang = (async (_u: string, init: any) => new Promise((_res, rej) => {
    init.signal.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' })));
  })) as unknown as typeof fetch;
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: hang, timeoutMs: 30 });
  const t0 = Date.now();
  await assert.rejects(agent.discover('research'), OCPTimeoutError);
  assert.ok(Date.now() - t0 < 2000);
  assert.throws(() => new OCPBrowserAgent({ registryUrl: REG, timeoutMs: 0 }));
});

test('registerWithWebMCP reports failure when no WebMCP API exists, and succeeds when present', async () => {
  const g = globalThis as any;
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: fakeFetch().f });
  const savedAi = g.ai;
  delete g.ai;
  try {
    const res = agent.registerWithWebMCP();
    assert.equal(res.registered, false);
    assert.match(res.reason!, /no WebMCP API/);
    assert.throws(() => agent.registerWithWebMCP({ throwOnFailure: true }), /WebMCP registration failed/);

    g.ai = { registerTool: () => { throw new Error('denied'); } };
    assert.deepEqual(agent.registerWithWebMCP(), { registered: false, reason: 'denied' });

    let tool: any;
    g.ai = { registerTool: (t: any) => { tool = t; } };
    assert.deepEqual(agent.registerWithWebMCP(), { registered: true });
    assert.equal(tool.name, 'ocp_share_knowledge');
    // the tool handler passes the domain through, so regulated domains are enforced
    const rej = await tool.handler({ domain: 'healthcare.imaging', insight: 'x', receiver: 'did:ocp:testnet:b' });
    assert.equal(rej.sent, false);
    const ok = await tool.handler({ domain: 'research', insight: 'x', receiver: 'did:ocp:testnet:b' });
    assert.equal(ok.sent, true);
    await assert.rejects(tool.handler({ domain: 'research', insight: 5, receiver: 'r' }), /insight/);
  } finally {
    if (savedAi === undefined) delete g.ai; else g.ai = savedAi;
  }
});

test('key-bound identity: id derived from public key, proofs verify, tampering and wrong ids fail', async () => {
  const identity = await BrowserIdentity.generate();
  assert.ok(['Ed25519', 'ECDSA-P256-SHA256'].includes(identity.algorithm));
  assert.match(identity.agentId, /^did:ocp:browser:[0-9a-f]{32}$/);
  const { f, calls } = fakeFetch();
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f, identity });
  assert.equal(agent.agentId, identity.agentId);
  assert.throws(() => new OCPBrowserAgent({ registryUrl: REG, identity, agentId: 'did:ocp:browser:spoofed' }), /does not match/);

  const r = await agent.shareKnowledge({ content: 'signed' }, 'did:ocp:testnet:b', { domains: ['research'] });
  assert.equal(r.sent, true);
  const sent = JSON.parse(calls[0].init.body);
  const { identity_proof: proof, ...unsigned } = sent;
  const bytes = utf8(canonicalJson(unsigned));
  assert.equal(await BrowserIdentity.verify(proof, bytes, sent.sender.agent_id), true);
  assert.equal(await BrowserIdentity.verify(proof, utf8(canonicalJson({ ...unsigned, payload: { content: 'evil' } })), sent.sender.agent_id), false);
  assert.equal(await BrowserIdentity.verify(proof, bytes, 'did:ocp:browser:' + '0'.repeat(32)), false, 'id not derived from this key');
  assert.equal(await BrowserIdentity.verify({ ...proof, algorithm: 'RSA' as any }, bytes), false);
  // fallback path: explicit ECDSA P-256
  const ec = await BrowserIdentity.generate({ prefer: 'ECDSA-P256-SHA256' });
  assert.equal(ec.algorithm, 'ECDSA-P256-SHA256');
  assert.equal(await BrowserIdentity.verify(await ec.prove(bytes), bytes, ec.agentId), true);
  assert.notEqual(ec.agentId, identity.agentId);
});

test('works without crypto.randomUUID (insecure contexts)', async () => {
  const orig = Object.getOwnPropertyDescriptor(globalThis, 'crypto')!;
  Object.defineProperty(globalThis, 'crypto', {
    configurable: true, writable: true,
    value: { getRandomValues: (a: Uint8Array) => nodeCrypto.randomFillSync(a), subtle: (nodeCrypto.webcrypto as any).subtle },
  });
  try {
    const { f } = fakeFetch();
    const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f });
    assert.match(agent.agentId, /^did:ocp:browser:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    const r = await agent.shareKnowledge({ content: 'x' }, 'did:ocp:testnet:b');
    assert.equal(r.sent, true);
    assert.match(r.messageId, /^msg-[0-9a-f-]{36}$/);
  } finally {
    Object.defineProperty(globalThis, 'crypto', orig);
  }
});

test('cascade breaker is active in full mode and the autonomy gate fails closed', async () => {
  const { f } = fakeFetch();
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f, evlMode: 'full' });
  const r = await agent.evl.validate({
    message_id: 'm', message_type: 'task_request', sender: { agent_id: 'a' }, receiver: { agent_id: 'b' },
    payload: { constraints: { required_capabilities: ['cap:robotics:arm'] } }, metadata: { tags: [], ethics: {} },
  });
  assert.equal(r.code, 'EVL-008');
  assert.throws(() => new OCPBrowserAgent({ registryUrl: REG, evlMode: 'bogus' as any }), /unknown evlMode/);
});

// ---------------------------------------------------------------- hardening

function humanKit() {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('ed25519');
  return {
    sign: (b: Uint8Array) => Buffer.from(nodeCrypto.sign(null, b, privateKey)).toString('hex'),
    verify: (b: Uint8Array, sig: string, approver: string) =>
      approver === 'human-1' && nodeCrypto.verify(null, b, publicKey, Buffer.from(sig, 'hex')),
  };
}

const ROBOT_INSIGHT = { content: 'move arm', constraints: { required_capabilities: ['cap:robotics:arm'], ethics: { autonomous_execution: true } } };

test('human approval: needs message_id AND task_hash, is single use, and gates a physical-actuator share', async () => {
  const human = humanKit();
  const { f, calls } = fakeFetch();
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f, evlMode: 'full', approvalVerifier: human.verify });
  const recv = 'did:ocp:testnet:b';
  const mk = (over: Record<string, unknown> = {}, messageId = 'msg-robot-1') => {
    const base: any = { message_id: messageId, approver_id: 'human-1', approved_at: new Date().toISOString(), method: 'mfa' };
    base.task_hash = agent.taskHash(ROBOT_INSIGHT, recv, { messageId });
    const a: any = { ...base, ...over };
    const signable = { ...a };
    for (const k of Object.keys(a)) if (a[k] === null) delete a[k];
    a.signature = human.sign(OCPBrowserAgent.approvalSigningBytes({ message_id: 'x', task_hash: 'x', ...signable, ...Object.fromEntries(Object.entries(signable).filter(([, v]) => v === null).map(([k]) => [k, 'x'])) }));
    return a;
  };
  // no approval at all
  assert.equal((await agent.shareKnowledge(ROBOT_INSIGHT, recv, { messageId: 'msg-robot-0' })).evl.code, 'EVL-008');
  // approval without task_hash (message_id binding alone is not enough)
  const noHash = await agent.shareKnowledge(ROBOT_INSIGHT, recv, { messageId: 'msg-robot-1', humanApproval: mk({ task_hash: null }) });
  assert.equal(noHash.sent, false);
  assert.equal(noHash.evl.code, 'EVL-008');
  // approval without message_id
  assert.equal((await agent.shareKnowledge(ROBOT_INSIGHT, recv, { messageId: 'msg-robot-1', humanApproval: mk({ message_id: null }) })).sent, false);
  // approval bound to a different message
  assert.equal((await agent.shareKnowledge(ROBOT_INSIGHT, recv, { messageId: 'msg-robot-2', humanApproval: mk({}, 'msg-robot-1') })).sent, false);
  assert.equal(calls.length, 0);
  // good approval passes once ...
  const approval = mk();
  const ok = await agent.shareKnowledge(ROBOT_INSIGHT, recv, { messageId: 'msg-robot-1', humanApproval: approval });
  assert.equal(ok.sent, true, ok.evl.reason);
  // ... and the replayed approval is refused
  const again = await agent.shareKnowledge(ROBOT_INSIGHT, recv, { messageId: 'msg-robot-1', humanApproval: approval });
  assert.equal(again.sent, false);
  assert.match(again.evl.reason!, /already used/);
  assert.equal(calls.length, 1);
});

test('NaN / Infinity in an insight is refused before validation (JSON would turn it into null and hide it)', async () => {
  const { f, calls } = fakeFetch();
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f });
  for (const bad of [Number.NaN, Infinity, -Infinity]) {
    await assert.rejects(agent.shareKnowledge({ content: 'x', age: bad }, 'did:ocp:testnet:b'), /finite number/);
    await assert.rejects(agent.shareKnowledge({ content: 'x', nested: { list: [1, bad] } }, 'did:ocp:testnet:b'), /finite number/);
  }
  assert.equal(calls.length, 0);
  // non-numeric ages are suspicious (minor targeting) and rejected by the EVL
  for (const age of ['12', 'abc', true]) {
    const r = await agent.shareKnowledge({ content: 'x', age }, 'did:ocp:testnet:b');
    assert.equal(r.sent, false, String(age));
    assert.equal(r.evl.code, 'EVL-009');
  }
});

test("tags use ASCII-only stripping: '\x1fhealthcare' / NBSP are not healthcare, ' Healthcare\n' is", async () => {
  const { f } = fakeFetch();
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f });
  const m1 = agent.buildMessage({ content: 'x' }, 'did:ocp:testnet:b', { domains: ['\x1fhealthcare', ' healthcare', ' Healthcare\n'] });
  assert.deepEqual(m1.metadata.domains, ['\x1fhealthcare', ' healthcare', 'Healthcare']);
  // the regulated one is still caught (no consent token) ...
  assert.equal((await agent.shareKnowledge({ content: 'x' }, 'did:ocp:testnet:b', { domains: [' Healthcare\n'] })).sent, false);
  // ... while the look-alikes are just other tags
  assert.equal((await agent.shareKnowledge({ content: 'x' }, 'did:ocp:testnet:b', { domains: ['\x1fhealthcare', ' healthcare'] })).sent, true);
});

test('messageId option is validated', () => {
  const agent = new OCPBrowserAgent({ registryUrl: REG });
  assert.throws(() => agent.buildMessage({ content: 'x' }, 'did:ocp:testnet:b', { messageId: '  ' }), /messageId/);
  assert.equal(agent.buildMessage({ content: 'x' }, 'did:ocp:testnet:b', { messageId: 'm-1' }).message_id, 'm-1');
});

test('a consent token with an audience is rejected when the receiver differs (audience always supplied by the receiver id)', async () => {
  const kit = issuerKit();
  const { f, calls } = fakeFetch();
  const agent = new OCPBrowserAgent({ registryUrl: REG, fetch: f, consentVerifier: kit.verifier });
  const tok = await consentFor(agent, kit, 'healthcare', 'did:ocp:testnet:b');
  assert.equal((await agent.shareKnowledge({ content: 'x' }, 'did:ocp:testnet:b', { domains: ['healthcare'], consentTokens: [tok] })).sent, true);
  assert.equal((await agent.shareKnowledge({ content: 'x' }, 'did:ocp:testnet:c', { domains: ['healthcare'], consentTokens: [tok] })).sent, false);
  assert.equal(calls.length, 1);
});
