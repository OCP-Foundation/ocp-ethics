import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthorizationManager, CASCADE_PAUSE_MINUTES, CASCADE_THRESHOLD_AGENTS, CASCADE_THRESHOLD_HOURS,
  CascadeCircuitBreaker, ConfigError, EVLMode, EventBus, EventType, KnowledgeMarketplace, REGULATED_DOMAINS,
  Role, SENSITIVE_DOMAIN_EPSILON, SENSITIVE_EPSILON, SelectiveDisclosureEngine, capabilityCovers, contentKey,
  createEvent, defaultConfig, defaultPolicy, parseConfig, validateConfig, RiskClassifier, RiskTier,
  EVLPluginRegistry, domainMatches, extractDomains, normalizeTags, EVLCode, PHYSICAL_ACTUATOR_DOMAINS,
} from '../src/index';
import type { PartialDisclosure } from '../src/index';
import { loadJson } from './helpers';

const py = loadJson('test', 'fixtures', 'python_interop.json');

// ---------------------------------------------------------------- constants

test('constants are in sync with Python', () => {
  assert.equal(CASCADE_THRESHOLD_AGENTS, 50);
  assert.equal(CASCADE_THRESHOLD_HOURS, 24);
  assert.equal(CASCADE_PAUSE_MINUTES, 60);
  assert.equal(SENSITIVE_DOMAIN_EPSILON, 1.0);
  assert.equal(SENSITIVE_EPSILON, 1.0);
  assert.deepEqual([...REGULATED_DOMAINS].sort(), [
    'education.assessment', 'finance', 'finance.credit', 'healthcare', 'healthcare.cardiology',
    'healthcare.genomics', 'healthcare.mental_health', 'healthcare.oncology', 'healthcare.pharmacology',
    'healthcare.radiology', 'legal', 'legal.compliance', 'legal.contract_analysis', 'legal.litigation',
  ].sort());
  assert.deepEqual([...PHYSICAL_ACTUATOR_DOMAINS].sort(), ['defense', 'infrastructure', 'medical_device', 'robotics']);
  assert.equal(EVLCode.EVL_013, 'EVL-013');
  assert.equal(EVLCode.EVL_014, 'EVL-014');
  assert.equal(EVLCode.EVL_015, 'EVL-015');
  assert.throws(() => (REGULATED_DOMAINS as Set<string>).add('x'), /read-only/);
  assert.equal(REGULATED_DOMAINS.has('x'), false);
});

test('domain helpers', () => {
  assert.equal(domainMatches('healthcare.imaging', 'healthcare'), true);
  assert.equal(domainMatches('healthcarex', 'healthcare'), false);
  assert.equal(domainMatches('', 'healthcare'), false);
  assert.equal(domainMatches('healthcare', ''), false);
  assert.deepEqual(normalizeTags([' A ', 'a', '', 5, 'b']), ['a', 'b']);
  assert.deepEqual([...extractDomains({ payload: { capabilities: ['cap:robotics:arm'] }, metadata: { tags: ['X'] } })].sort(), ['robotics', 'robotics.arm', 'x']);
});

// ---------------------------------------------------------------- cascade

test('cascade breaker: threshold, window, pause, clear, reset, eviction', async () => {
  let t = 1000;
  const b = new CascadeCircuitBreaker({ thresholdAgents: 3, windowHours: 1, pauseMinutes: 10, clock: () => t });
  b.recordPropagation('m', 'a'); b.recordPropagation('m', 'a'); b.recordPropagation('m', 'b');
  assert.equal(await b.check('m'), false, 'unique agents count');
  b.recordPropagation('m', 'c');
  assert.equal(await b.check('m'), true);
  assert.equal(b.getActiveCascades().length, 1);
  t += 599;
  assert.equal(await b.check('m'), true, 'still paused');
  t += 2;
  assert.equal(await b.check('m'), false, 'pause expired and history forgotten');
  assert.equal(await b.check('m'), false, 'does not immediately re-trigger');

  for (const a of ['a', 'b', 'c']) b.recordPropagation('n', a);
  assert.equal(await b.check('n'), true);
  assert.throws(() => b.clearPause('n', ''), /clearedBy/);
  b.clearPause('n', 'originator');
  assert.equal(await b.check('n'), false);

  for (const a of ['a', 'b', 'c']) b.recordPropagation('w', a);
  t += 3601; // outside the 1h window
  assert.equal(await b.check('w'), false);

  b.recordPropagation('x', 'a'); b.recordPropagation('x', 'b'); b.recordPropagation('x', 'c');
  b.reset();
  assert.equal(await b.check('x'), false);
  assert.equal(b.trackedKeys, 0);
  // content-keyed tracking defeats message-id variation
  const key = contentKey('same body');
  for (const [i, a] of ['a', 'b', 'c'].entries()) b.recordPropagation(`id-${i}`, a, key);
  assert.equal(await b.check('id-99', key), true);
  assert.match(key, /^sha256:[0-9a-f]{64}$/);
});

test('cascade breaker defaults come from constants', () => {
  const b = new CascadeCircuitBreaker();
  assert.equal(b.threshold, CASCADE_THRESHOLD_AGENTS);
  assert.equal(b.window, CASCADE_THRESHOLD_HOURS * 3600);
  assert.equal(b.pauseDuration, CASCADE_PAUSE_MINUTES * 60);
  assert.throws(() => new CascadeCircuitBreaker({ thresholdAgents: 0 }));
});

// ---------------------------------------------------------------- authorization

test('authorization: only roots or delegatable holders may grant; role is not hardcoded', () => {
  const am = new AuthorizationManager(['root']);
  assert.throws(() => am.grantLease('cap:x', 'bob', 'mallory'), /no delegatable lease/);
  const viewer = am.grantLease('cap:x', 'alice', 'root', 30, Role.VIEWER);
  assert.equal(viewer.role, Role.VIEWER);
  assert.match(viewer.leaseId, /^lease-[0-9a-f-]{36}$/);
  assert.notEqual(am.grantLease('cap:x', 'alice', 'root').leaseId, am.grantLease('cap:x', 'alice', 'root').leaseId);
  assert.throws(() => am.grantLease('cap:x', 'bob', 'alice'), /no delegatable lease/, 'non-delegatable lease cannot grant');

  const admin = am.grantLease('cap:y:*', 'carol', 'root', 10, Role.ADMINISTRATOR, true);
  const child = am.grantLease('cap:y:read', 'dave', 'carol', 365, Role.CONTRIBUTOR);
  assert.ok(child.validUntil <= admin.validUntil, 'child never outlives parent');
  assert.throws(() => am.grantLease('cap:z', 'eve', 'carol'), /no delegatable lease/);
  const mid = am.grantLease('cap:y:w', 'mid', 'root', 5, Role.CONTRIBUTOR, true);
  assert.throws(() => am.grantLease('cap:y:w', 'low', 'mid', 1, Role.ADMINISTRATOR), /higher/);
  assert.throws(() => am.grantLease('*', 'x', 'carol'), /global wildcard/);
  assert.throws(() => am.grantLease('cap:q', 'x', 'root', -1), /positive/);
  assert.throws(() => am.grantLease('cap:q', 'x', 'root', 1, 'god'), /invalid role/);

  assert.equal(am.checkPermission('dave', 'cap:y:read'), true);
  assert.equal(am.checkPermission('dave', 'cap:y:read', Role.ADMINISTRATOR), false);
  assert.equal(am.checkPermission('dave', 'cap:y:other'), false);
  assert.equal(am.checkPermission('nobody', 'cap:y:read'), false);
  assert.deepEqual(am.checkPermissionWithReason('nobody', 'cap:q'), [false, 'No valid lease for cap:q']);
  assert.equal(capabilityCovers('cap:y:*', 'cap:y:'), false);
  assert.equal(capabilityCovers('cap:*:x', 'cap:a:x'), false);

  // revocation cascades to children and requires authority
  assert.throws(() => am.revokeLease(admin.leaseId, 'mallory'), /may not revoke/);
  assert.equal(am.revokeLease('lease-nope', 'root'), false);
  assert.equal(am.revokeLease(admin.leaseId, 'root'), true);
  assert.equal(am.checkPermission('dave', 'cap:y:read'), false, 'child revoked with parent');
  assert.equal(am.checkPermission('mid', 'cap:y:w'), true);
  assert.equal(mid.delegatable, true);
});

test('authorization: expired leases are purged and invalid', async () => {
  const am = new AuthorizationManager(['root']);
  am.grantLease('cap:x', 'a', 'root', 0.00001); // ~0.86s
  assert.equal(am.checkPermission('a', 'cap:x'), true);
  await new Promise((r) => setTimeout(r, 1000));
  assert.equal(am.checkPermission('a', 'cap:x'), false);
  assert.equal(am.getActiveLeases('a').length, 0);
  assert.equal(am.purgeExpired(), 1);
  assert.equal(am.purgeExpired(), 0);
});

// ---------------------------------------------------------------- events / marketplace

test('events: uuid ids, once-per-event handlers, isolation, bounded log', async () => {
  const bus = new EventBus(3);
  const sub = bus.subscribe('s', [EventType.KNOWLEDGE_SHARED], { tag: 'x' });
  assert.match(sub.id, /^sub-[0-9a-f-]{36}$/);
  assert.notEqual(bus.subscribe('s', []).id, sub.id);
  const seen: string[] = [];
  bus.on(EventType.KNOWLEDGE_SHARED, () => { throw new Error('bad handler'); });
  bus.on(EventType.KNOWLEDGE_SHARED, (e) => { seen.push(e.eventId); });
  const e1 = createEvent(EventType.KNOWLEDGE_SHARED, 'src', { tag: 'x' });
  assert.match(e1.eventId, /^evt-[0-9a-f-]{36}$/);
  assert.match(e1.timestamp, /\.\d{3}Z$/);
  await bus.publish(e1);
  await bus.publish(createEvent(EventType.KNOWLEDGE_SHARED, 'src', { tag: 'other' }));
  assert.deepEqual(seen, [e1.eventId], 'filtered event not delivered');
  assert.equal(bus.handlerErrors.length, 1);
  for (let i = 0; i < 5; i++) await bus.publish(createEvent(EventType.BOND_FORMED, 's'));
  assert.equal(bus.getEvents().length, 3);
  bus.unsubscribe(sub.id);
  await bus.publish(createEvent(EventType.KNOWLEDGE_SHARED, 'src', { tag: 'x' }));
  assert.equal(seen.length, 1);
});

test('marketplace: validation, uuid ids, server-controlled integrity fields', () => {
  const m = new KnowledgeMarketplace();
  const l = m.publish('pub', 'healthcare.x', 'T', { qualityScore: 0.5 });
  assert.match(l.listingId, /^kl-[0-9a-f-]{36}$/);
  assert.equal(l.evlValidated, false);
  assert.throws(() => m.publish('', 'd', 't'), /non-empty/);
  assert.throws(() => m.publish('p', 'd', 't', { qualityScore: 2 }), /out of range/);
  assert.throws(() => m.publish('p', 'd', 't', { qualityScore: NaN }), /out of range/);
  assert.equal(m.search('healthcare', 0, 10, 20, true).length, 0);
  assert.equal(m.markEvlValidated(l.listingId, 'operator'), true);
  assert.equal(m.search('healthcare', 0, 10, 20, true).length, 1);
  assert.equal(m.rate(l.listingId, 1, 'pub'), false, 'publisher cannot self-rate');
  assert.equal(m.rate(l.listingId, 1, 'r1'), true);
  assert.equal(m.rate(l.listingId, 1, 'r1'), false, 'one rating per rater');
  assert.equal(m.search('healthcare')[0].qualityScore, 1, 'first rating replaces the initial self-reported score (Python parity)');
  assert.equal(m.rate(l.listingId, 0, 'r2'), true);
  assert.equal(m.search('healthcare')[0].qualityScore, 0.5);
  const copy = m.search('healthcare')[0]; copy.evlValidated = false; copy.qualityScore = 0;
  assert.equal(m.search('healthcare')[0].qualityScore, 0.5, 'search returns copies');
});

// ---------------------------------------------------------------- selective disclosure

test('selective disclosure: salted Merkle commitment, per-field verification, tamper detection', () => {
  const eng = new SelectiveDisclosureEngine();
  const k = { conclusions: 'ok', methodology: 'secret method', raw_data: [1, 2, 3], confidence: 3, note: 'é😀', extra: { b: 1, a: [null, true] } };
  const p = eng.disclose(k, defaultPolicy());
  assert.deepEqual(Object.keys(p.disclosed).sort(), ['conclusions', 'confidence', 'extra', 'note']);
  assert.equal(p.redactedCount, 2);
  assert.equal(p.leafCount, 6);
  assert.ok(!('methodology' in p.salts) && !('raw_data' in p.proofs));
  assert.equal(eng.verifyAll(p), true);
  // salted: two commitments over identical knowledge differ
  assert.notEqual(eng.disclose(k, defaultPolicy()).commitmentHash, p.commitmentHash);
  // tamper with a disclosed value / salt / proof
  const t1: PartialDisclosure = structuredClone(p); t1.disclosed.conclusions = 'forged';
  assert.equal(SelectiveDisclosureEngine.verifyField(t1, 'conclusions'), false);
  const t2: PartialDisclosure = structuredClone(p); t2.salts.note = '00'.repeat(16);
  assert.equal(SelectiveDisclosureEngine.verifyField(t2, 'note'), false);
  const t3: PartialDisclosure = structuredClone(p); t3.proofs.note.path[0][0] = t3.proofs.note.path[0][0] === 'L' ? 'R' : 'L';
  assert.equal(SelectiveDisclosureEngine.verifyField(t3, 'note'), false);
  const t3b: PartialDisclosure = structuredClone(p); t3b.proofs.note.index = 99;
  assert.equal(SelectiveDisclosureEngine.verifyField(t3b, 'note'), false);
  const t4: PartialDisclosure = structuredClone(p); t4.commitmentHash = '0'.repeat(64);
  assert.equal(eng.verifyAll(t4), false);
  assert.equal(SelectiveDisclosureEngine.verifyField(p, 'methodology'), false);
  // redactFields and flags
  const p2 = eng.disclose(k, defaultPolicy({ redactFields: ['note'], shareMethodology: true }));
  assert.ok('methodology' in p2.disclosed && !('note' in p2.disclosed));
  assert.equal(eng.verifyAll(p2), true);
  assert.throws(() => eng.disclose({}, defaultPolicy()), /non-empty/);
  // the old unsalted hash of the whole object must not be the commitment
  assert.notEqual(p.commitmentHash, require('node:crypto').createHash('sha256').update(JSON.stringify(k)).digest('hex'));
});

test('selective disclosure: verifies a disclosure produced by the Python reference', () => {
  const eng = new SelectiveDisclosureEngine();
  assert.equal(py.selective.leafCount, 7);
  assert.equal(eng.verifyAll(py.selective as PartialDisclosure), true);
  const forged = structuredClone(py.selective); forged.disclosed.conclusions = 'x';
  assert.equal(eng.verifyAll(forged), false);
});

// ---------------------------------------------------------------- config / modes / risk

test('config: strict parsing and validation', () => {
  const cfg = parseConfig({ agent_name: 'a', ethics_contact: 'e@x', evl_mode: 'full', registry_url: 'https://reg.example/ocp/v1' });
  assert.equal(cfg.agentName, 'a');
  assert.equal(cfg.cascadeThreshold, 50);
  assert.deepEqual(parseConfig(null), defaultConfig);
  assert.throws(() => parseConfig({ bogus: 1 }), ConfigError);
  assert.throws(() => parseConfig({ listenPort: '80' }), /listenPort must be int/);
  assert.throws(() => parseConfig({ strictBias: 1 }), /bool/);
  assert.throws(() => parseConfig({ evlMode: 'ultra' }), /invalid evlMode/);
  assert.throws(() => parseConfig('x'), ConfigError);
  assert.throws(() => parseConfig({ registryUrl: 'http://evil.example/ocp' }), /https/);
  assert.throws(() => parseConfig({ registryUrl: 'javascript:alert(1)' }), ConfigError);
  assert.doesNotThrow(() => parseConfig({ registryUrl: 'http://localhost:8422/ocp/v1' }));
  assert.doesNotThrow(() => parseConfig({ registryUrl: 'http://127.0.0.1:1/x' }));
  assert.deepEqual(validateConfig(cfg), [true, []]);
  const ok = parseConfig({ agentName: 'a', ethicsContact: 'e' });
  assert.deepEqual(validateConfig(ok), [true, []]);
  const bad = { ...ok, ealRetentionDays: 30, listenPort: 70000, cascadeThreshold: 0 };
  const [valid, issues] = validateConfig(bad);
  assert.equal(valid, false);
  assert.equal(issues.length, 3);
  assert.throws(() => { (defaultConfig as any).agentName = 'x'; });
});

test('EVLMode presets', () => {
  assert.equal(EVLMode.minimal().isEnabled('prohibited_use_scan'), true);
  assert.equal(EVLMode.minimal().isEnabled('cascade_check'), false);
  assert.equal(EVLMode.custom({ cascade_check: true }).isStepEnabled('consent_verification'), true);
  assert.throws(() => EVLMode.custom({ nope: true } as any), /unknown EVL steps/);
  assert.equal(EVLMode.fromRiskTier('garbage').name, 'full');
  assert.equal(EVLMode.fromRiskTier(' LIMITED ').name, 'standard');
  assert.equal(EVLMode.fromRiskTier(undefined).name, 'full');
  assert.equal(EVLMode.minimal().mergedWith(EVLMode.standard()).isStepEnabled('autonomy_gate'), true);
});

test('risk classifier', () => {
  const rc = new RiskClassifier();
  assert.equal(rc.classify(['healthcare'], ['cap:vision:imaging']), RiskTier.HIGH);
  assert.equal(rc.classify(['healthcare.oncology'], ['cap:vision:imaging']), RiskTier.HIGH);
  assert.equal(rc.classify(['research'], ['cap:custom:mil:lethal_force']), RiskTier.UNACCEPTABLE);
  assert.equal(rc.classify(['research'], ['cap:x:y']), RiskTier.MINIMAL);
  assert.equal(rc.classify(['legal.compliance'], ['cap:nlp:classification']), RiskTier.LIMITED);
});

test('plugin registry basics', () => {
  const reg = new EVLPluginRegistry();
  assert.throws(() => reg.register({ name: '', handler: async () => ({ passed: true }) }), /invalid plugin/);
  reg.register({ name: 'a', handler: async () => ({ passed: true }) });
  assert.deepEqual(reg.listPlugins(), [{ name: 'a', after: 'bias_check', required: false }]);
  reg.unregister('a');
  assert.equal(reg.pluginCount, 0);
});

test('risk classifier: a domain-wide rule applies without a listed capability, to sub-domains and in any case', () => {
  const c = new RiskClassifier();
  const cases: Array<[string[], string[]]> = [
    [['healthcare.oncology'], ['cap:other:thing']], [['healthcare'], []], [['healthcare.oncology'], []],
    [['Healthcare'], ['cap:vision:imaging']], [['healthcare'], ['CAP:Vision:Imaging']], [[' healthcare '], []],
  ];
  for (const [d, caps] of cases) assert.equal(c.classify(d, caps), RiskTier.HIGH, JSON.stringify([d, caps]));
  assert.equal(c.classify([], []), RiskTier.MINIMAL);
  assert.equal(c.classify(['research.other'], ['cap:data:clustering']), RiskTier.MINIMAL);
  assert.equal(c.classify(['legal.compliance'], ['cap:nlp:classification']), RiskTier.LIMITED);
  assert.equal(c.classify(['legal.compliance'], []), RiskTier.MINIMAL);
  assert.equal(c.classify(['healthcare'], ['cap:custom:mil:lethal_force']), RiskTier.UNACCEPTABLE);
  assert.equal(new RiskClassifier({ 'Robotics|*': RiskTier.HIGH }).classify(['robotics.arm'], []), RiskTier.HIGH);
});
