/** Cross-language conformance: replay sdk/test-vectors/eal_vectors.json (specs/CANONICAL.md). */
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EAL, EALIntegrityError, InMemoryEALStorage, canonicalHash, canonicalJson, computeEntryHash,
  entrySigningBytes, normalizeEntry, GENESIS_HASH, ENTRY_FIELDS, parseTimestamp, formatTimestamp,
} from '../src/index';
import { loadVectors } from './helpers';

const V = loadVectors();

test('vector file sanity', () => {
  assert.equal(V.genesis_prev_hash, GENESIS_HASH);
  assert.deepEqual(V.entry_fields, [...ENTRY_FIELDS]);
});

test('timestamp vectors', () => {
  for (const t of V.timestamp_vectors) {
    const ms = parseTimestamp(t.input);
    assert.notEqual(ms, null, t.input);
    assert.equal(formatTimestamp(ms!), t.canonical, t.input);
  }
  assert.equal(parseTimestamp('2026-11-05T12:00:00'), null, 'timezone-less input is invalid');
  assert.equal(parseTimestamp('2026-02-30T12:00:00Z'), null);
});

test('canonical JSON vectors', () => {
  for (const v of V.canonical_json_vectors) {
    assert.equal(canonicalJson(v.input), v.canonical_json, v.name);
    assert.equal(canonicalHash(v.input), v.sha3_256, v.name);
  }
});

test('entry vectors: canonical json, signing json, entry hash', () => {
  for (const v of V.entry_vectors) {
    const entry = normalizeEntry(v.entry);
    assert.equal(canonicalJson(entry), v.canonical_json, v.name);
    assert.equal(computeEntryHash(entry), v.entry_hash, v.name);
    assert.equal(canonicalHash(v.entry), v.entry_hash, `${v.name} (raw, with nulls)`);
    assert.equal(Buffer.from(entrySigningBytes(entry)).toString('ascii'), v.signing_json, v.name);
  }
});

test('chain vectors: hashes link and head matches', () => {
  let prev = V.chain_vectors.genesis_prev_hash;
  for (const e of V.chain_vectors.entries) {
    assert.equal(e.entry.prev_hash, prev);
    assert.equal(canonicalJson(e.entry), e.canonical_json);
    assert.equal(computeEntryHash(e.entry), e.entry_hash);
    prev = e.entry_hash;
  }
  assert.equal(prev, V.chain_vectors.head_hash);
});

test('EAL.load replays the vector chain, honours anchor, detects tampering and truncation', async () => {
  const entries = V.chain_vectors.entries.map((e: any) => e.entry);
  const mk = (list: any[]) => {
    const st = new InMemoryEALStorage();
    for (const e of list) st.entries.push(structuredClone(e));
    return st;
  };
  const eal = new EAL('did:ocp:testnet:node-vector01', { storage: mk(entries) });
  await eal.load();
  assert.equal(eal.length, entries.length);
  assert.equal(eal.anchor().head, V.chain_vectors.head_hash);
  assert.equal(await eal.verifyChain(), true);
  assert.equal(await eal.verifyChain({ head: V.chain_vectors.head_hash, length: entries.length }), true);

  // pinned external anchor catches truncation of the tail
  const trunc = new EAL('n', { storage: mk(entries.slice(0, 2)) });
  await trunc.load();
  await assert.rejects(trunc.verifyChain({ head: V.chain_vectors.head_hash, length: 3 }), EALIntegrityError);

  // anchor persisted in storage catches truncation at load time
  const st = mk(entries.slice(0, 2));
  st.setAnchor({ head: V.chain_vectors.head_hash, length: 3 });
  await assert.rejects(new EAL('n', { storage: st }).load(), /truncated/);

  // modified middle entry -> broken link
  const bad = structuredClone(entries);
  bad[1].evl_reason = 'tampered';
  await assert.rejects(new EAL('n', { storage: mk(bad) }).load(), /Chain break/);
});
