import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EAL, EALIntegrityError, InMemoryEALStorage, canonicalJson, computeEntryHash, GENESIS_HASH,
} from '../src/index';
import { keypair } from './helpers';

const pass = { status: 'PASS', checksPerformed: ['prohibited_use_scan'], warnings: [] };

test('canonical JSON rejects floats, NaN, undefined array items and exotic objects', () => {
  assert.throws(() => canonicalJson({ a: 1.5 }), /floating point/);
  assert.throws(() => canonicalJson({ a: NaN }), /NaN/);
  assert.throws(() => canonicalJson({ a: Infinity }), /NaN\/Infinity/);
  assert.throws(() => canonicalJson([undefined]), /undefined/);
  assert.throws(() => canonicalJson({ d: new Date() }), /unsupported/);
  assert.throws(() => canonicalJson({ n: 2 ** 53 }), /bigint/);
  assert.equal(canonicalJson({ n: 2n ** 60n }), '{"n":1152921504606846976}');
  assert.equal(canonicalJson({ a: undefined, b: null, c: 1 }), '{"c":1}');
  assert.equal(canonicalJson({ z: [null] }), '{"z":[null]}');
});

test('canonical JSON: ensure_ascii, surrogate pairs, DEL, key order by code point', () => {
  assert.equal(canonicalJson({ s: '\u007f/\u00e9😀' }), '{"s":"\\u007f/\\u00e9\\ud83d\\ude00"}');
  // astral key must sort after U+FFFF-range BMP key under code point order (Python), unlike UTF-16 order
  assert.equal(canonicalJson({ '😀': 1, '\uffee': 2 }), '{"\\uffee":2,"\\ud83d\\ude00":1}');
});

test('log builds a snake_case chain that verifies; entries are copies', async () => {
  const eal = new EAL('node-1');
  const e1 = await eal.log('m1', 'knowledge_share', 'a', 'b', pass);
  const e2 = await eal.log('m2', 'task_request', 'a', 'c', { status: 'REJECT', checksPerformed: ['x'], code: 'EVL-007', reason: 'r', remediation: 'h', warnings: ['w'] });
  assert.equal(e1.prev_hash, GENESIS_HASH);
  assert.equal(e2.prev_hash, computeEntryHash(e1));
  assert.equal(e2.evl_code, 'EVL-007');
  assert.equal(e2.remediation_hint, 'h');
  assert.deepEqual(e2.warnings, ['w']);
  assert.match(e1.timestamp, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
  assert.equal(await eal.verifyChain(), true);
  e1.evl_result = 'HACKED';
  eal.entries[0].evl_result = 'HACKED';
  assert.equal(await eal.verifyChain(), true, 'returned copies cannot corrupt the log');
  assert.equal(eal.length, 2);
});

test('log rejects floats in extra fields and unknown extra fields without changing the chain', async () => {
  const eal = new EAL('node-1');
  await assert.rejects(eal.log('m', 't', 'a', 'b', pass, { cascade_event: { x: 1.5 } }), /floating/);
  await assert.rejects(eal.log('m', 't', 'a', 'b', pass, { evil: 1 } as any), /may not be supplied/);
  assert.equal(eal.length, 0);
  await eal.log('m', 't', 'a', 'b', pass, { cascade_event: { agent_count: 51, n: null }, generation_count_observed: 0 });
  assert.equal(eal.lastEntry!.generation_count_observed, 0);
  assert.equal(await eal.verifyChain(), true);
});

test('concurrent log() calls serialise: no forks', async () => {
  const eal = new EAL('node-1');
  await Promise.all(Array.from({ length: 50 }, (_, i) => eal.log(`m${i}`, 't', 'a', 'b', pass)));
  assert.equal(eal.length, 50);
  assert.equal(new Set(eal.entries.map((e) => e.prev_hash)).size, 50);
  assert.equal(await eal.verifyChain(), true);
});

test('signatures: signed, hash covers signature, verified on chain verification', async () => {
  const k = keypair();
  const st = new InMemoryEALStorage();
  const eal = new EAL('node-1', { signer: (b) => k.sign(b), verifier: (b, s) => k.verify(b, s), storage: st });
  await eal.log('m1', 't', 'a', 'b', pass);
  await eal.log('m2', 't', 'a', 'b', pass);
  assert.ok(eal.entries.every((e) => typeof e.signature === 'string' && e.signature.length > 0));
  assert.equal(await eal.verifyChain(), true);

  // strip a signature in storage -> reload fails
  const stripped = new InMemoryEALStorage();
  stripped.entries = st.load();
  delete stripped.entries[0].signature;
  await assert.rejects(new EAL('node-1', { verifier: (b, s) => k.verify(b, s), storage: stripped }).load(), EALIntegrityError);

  // forge with another key
  const other = keypair();
  const forged = new InMemoryEALStorage();
  forged.entries = st.load();
  forged.entries[1].signature = other.sign(new TextEncoder().encode('x'));
  await assert.rejects(new EAL('node-1', { verifier: (b, s) => k.verify(b, s), storage: forged }).load());
});

test('in-memory tampering is detected by verifyChain', async () => {
  const eal = new EAL('node-1');
  for (let i = 0; i < 3; i++) await eal.log(`m${i}`, 't', 'a', 'b', pass);
  const chain = (eal as any).chain as any[];
  const saved = structuredClone(chain);

  chain[1].evl_result = 'REJECT';
  await assert.rejects(eal.verifyChain(), /Chain break/);
  (eal as any).chain = structuredClone(saved);

  chain.length = 0;
  (eal as any).chain = saved.slice(0, 2); // truncated tail
  await assert.rejects(eal.verifyChain(), /head mismatch/);

  (eal as any).chain = structuredClone(saved);
  (eal as any).chain[2].warnings = ['edited last entry'];
  await assert.rejects(eal.verifyChain(), /head mismatch/);
});

test('pinned anchor catches truncation even when internal state is rewritten consistently', async () => {
  const eal = new EAL('node-1');
  for (let i = 0; i < 3; i++) await eal.log(`m${i}`, 't', 'a', 'b', pass);
  const pinned = eal.anchor();
  const chain = (eal as any).chain as any[];
  chain.pop();
  (eal as any).lastHash = computeEntryHash(chain[chain.length - 1]);
  (eal as any).anchorState = { head: (eal as any).lastHash, length: 2 };
  assert.equal(await eal.verifyChain(), true, 'internally consistent');
  await assert.rejects(eal.verifyChain(pinned), /truncated/);
});

test('storage failure leaves chain unchanged; load resumes head and anchor', async () => {
  const st = new InMemoryEALStorage();
  const eal = new EAL('node-1', { storage: st });
  await eal.log('m1', 't', 'a', 'b', pass);
  const failing = { ...st, append: () => { throw new Error('disk full'); }, load: () => st.load(), getAnchor: () => st.getAnchor(), setAnchor: (a: any) => st.setAnchor(a) };
  const eal2 = new EAL('node-1', { storage: failing as any });
  await assert.rejects(eal2.log('m2', 't', 'a', 'b', pass), /disk full/);
  assert.equal(eal2.length, 1);

  const resumed = new EAL('node-1', { storage: st });
  const e2 = await resumed.log('m2', 't', 'a', 'b', pass);
  assert.equal(e2.prev_hash, eal.anchor().head);
  assert.equal(await resumed.verifyChain(), true);
});

test('query filters newest first', async () => {
  const eal = new EAL('node-1');
  await eal.log('m1', 't', 'a', 'b', pass);
  await eal.log('m2', 't', 'x', 'b', { status: 'REJECT' });
  assert.deepEqual((await eal.query()).map((e) => e.message_id), ['m2', 'm1']);
  assert.deepEqual((await eal.query({ evlResult: 'REJECT' })).map((e) => e.message_id), ['m2']);
  assert.deepEqual((await eal.query({ sender: 'a' })).map((e) => e.message_id), ['m1']);
  assert.deepEqual(await eal.query({ limit: 0 }), []);
});
