/**
 * Generates sdk/test-vectors/hybrid_signature_vectors_typescript.json: hybrid signatures produced by the
 * TypeScript SDK, which the Python test-suite verifies (cross-language interop, TS -> Python).
 * Run with: npm run gen:pq-vectors
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { hybridKeyPairFromSeeds, signHybrid, pqSupported } from '../src/post-quantum';

if (!pqSupported()) throw new Error('ML-DSA is not supported by this Node/OpenSSL (needs Node >= 24)');

const seedRange = (from: number) => Buffer.from(Array.from({ length: 32 }, (_, i) => from + i));
const key = hybridKeyPairFromSeeds(seedRange(128), seedRange(160)); // fixed seeds -> fixed public keys
const message = Buffer.from('ocp hybrid signature vector produced by the TypeScript SDK');
const good = signHybrid(message, key, { signedAt: '2026-01-01T00:00:00.000Z' });
const parsed = JSON.parse(good);

const flip = (b64: string, i: number) => {
  const raw = Buffer.from(b64, 'base64url');
  raw[i] ^= 1;
  return raw.toString('base64url');
};
const variant = (over: Record<string, string>) => JSON.stringify({ ...parsed, ...over });

const mk = (id: string, description: string, signature: string, expected: boolean, phase: number,
            msg: Buffer = message) =>
  ({ id, description, phase, message_hex: msg.toString('hex'), signature, accept_legacy_ed25519: null, expected });

const out = {
  spec: 'Hybrid signatures PRODUCED BY the TypeScript SDK (signHybrid); verified by Python in tests/test_pq_vectors.py.',
  signature_type: 'OcpHybridSignature2026',
  producer: 'sdk/typescript signHybrid',
  key: { classical_public_key_hex: Buffer.from(key.classical).toString('hex'), pq_public_key_hex: Buffer.from(key.postQuantum).toString('hex') },
  message_hex: message.toString('hex'),
  cases: [
    mk('ts-valid-p1', 'TypeScript-signed, phase 1', good, true, 1),
    mk('ts-valid-p2', 'TypeScript-signed, phase 2', good, true, 2),
    mk('ts-valid-p3', 'TypeScript-signed, phase 3', good, true, 3),
    mk('ts-wrong-message', 'valid signature over a different message', good, false, 1,
       Buffer.concat([message, Buffer.from('x')])),
    mk('ts-pq-bitflip', 'one bit flipped in the ML-DSA signature',
       variant({ postQuantumSignature: flip(parsed.postQuantumSignature, 10) }), false, 1),
    mk('ts-classical-bitflip', 'one bit flipped in the Ed25519 signature',
       variant({ classicalSignature: flip(parsed.classicalSignature, 3) }), false, 1),
    mk('ts-pq-stripped-p1', 'PQ half removed, phase 1 needs both', variant({ postQuantumSignature: '' }), false, 1),
    mk('ts-pq-stripped-p3', 'PQ half removed, phase 3', variant({ postQuantumSignature: '' }), false, 3),
  ],
};
const dest = path.resolve(process.cwd(), '..', 'test-vectors', 'hybrid_signature_vectors_typescript.json');
fs.writeFileSync(dest, JSON.stringify(out, null, 1) + '\n');
console.log(`wrote ${dest} (${out.cases.length} cases)`);
