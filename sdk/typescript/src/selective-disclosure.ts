/**
 * Selective Knowledge Disclosure — partial sharing with verifiable commitments.
 * Port of sdk/python/ocp/ethics/selective_disclosure.py (same commitment format).
 *
 * Commitment format (v1):
 *   - every top-level field gets a random 128-bit salt (32 hex chars)
 *   - leaf_i   = SHA-256( 0x00 || utf8( JSON([key, value, salt_hex]) ) )
 *   - node     = SHA-256( 0x01 || left || right )   (an odd trailing node is promoted unchanged)
 *   - leaves are ordered by key (Unicode code point); commitment = hex(Merkle root)
 *   - JSON is compact (no whitespace), object keys sorted by code point,
 *     non-ASCII emitted raw (UTF-8), as Python json.dumps(sort_keys=True,
 *     separators=(',',':'), ensure_ascii=False).
 *   - Interop caveat: floats whose JS and Python text forms differ (e.g. 1.0 vs
 *     1, 1e-07 vs 1e-7) will not commit identically; prefer ints/strings.
 * Salting stops brute-forcing redacted low-entropy values; Merkle paths let a
 * verifier check one disclosed field against the commitment without learning
 * the redacted ones.
 */
import { Obj, cmpCodePoints, isObj, randomBytes, sha256, timingSafeEqualStr, toHex, fromHex, utf8 } from './util';

export interface DisclosurePolicy {
  shareConclusions: boolean;
  shareMethodology: boolean;
  shareRawData: boolean;
  shareConfidence?: boolean;
  shareProvenance?: boolean;
  redactFields: string[];
  name?: string;
}

export interface PartialDisclosure {
  disclosed: Record<string, any>;
  commitmentHash: string;
  redactedCount: number;
  policy: string;
  /** salts for DISCLOSED fields only */
  salts: Record<string, string>;
  /** key -> {index, path: [[side, hex], ...]} */
  proofs: Record<string, { index: number; path: Array<[string, string]> }>;
  leafCount: number;
}

const FLAG_FIELDS: ReadonlyMap<string, keyof DisclosurePolicy> = new Map([
  ['methodology', 'shareMethodology'],
  ['raw_data', 'shareRawData'],
  ['conclusions', 'shareConclusions'],
  ['conclusion', 'shareConclusions'],
  ['confidence', 'shareConfidence'],
  ['provenance', 'shareProvenance'],
]);

/** Define an own data property (a plain `o['__proto__'] = v` would set the prototype instead). */
function setOwn<T>(o: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(o, key, { value, enumerable: true, writable: true, configurable: true });
}

/** Policy with the Python defaults (share conclusions/confidence/provenance; hide methodology/raw data). */
export function defaultPolicy(overrides: Partial<DisclosurePolicy> = {}): DisclosurePolicy {
  return {
    shareConclusions: true, shareMethodology: false, shareRawData: false,
    shareConfidence: true, shareProvenance: true, redactFields: [], name: 'custom', ...overrides,
  };
}

function canon(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  switch (typeof v) {
    case 'string': return JSON.stringify(v);
    case 'boolean': return v ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(v)) throw new Error('NaN/Infinity are not allowed');
      return String(v);
    case 'bigint': return v.toString();
    case 'object': {
      if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
      const keys = Object.keys(v as Obj).sort(cmpCodePoints);
      return '{' + keys.map((k) => JSON.stringify(k) + ':' + canon((v as Obj)[k])).join(',') + '}';
    }
    default: throw new Error(`unsupported type: ${typeof v}`);
  }
}

function cat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function leaf(key: string, value: unknown, saltHex: string): Uint8Array {
  return sha256(cat(Uint8Array.of(0), utf8(canon([key, value, saltHex]))));
}

function node(l: Uint8Array, r: Uint8Array): Uint8Array {
  return sha256(cat(Uint8Array.of(1), l, r));
}

function build(leaves: Uint8Array[]): { root: Uint8Array; levels: Uint8Array[][] } {
  const levels: Uint8Array[][] = [[...leaves]];
  while (levels[levels.length - 1].length > 1) {
    const cur = levels[levels.length - 1];
    const nxt: Uint8Array[] = [];
    for (let i = 0; i < cur.length; i += 2) nxt.push(i + 1 < cur.length ? node(cur[i], cur[i + 1]) : cur[i]);
    levels.push(nxt);
  }
  return { root: levels[levels.length - 1][0], levels };
}

function path(levels: Uint8Array[][], index: number): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const level of levels.slice(0, -1)) {
    const sib = index ^ 1;
    if (sib < level.length) out.push([sib < index ? 'L' : 'R', toHex(level[sib])]);
    index = Math.floor(index / 2);
  }
  return out;
}

export class SelectiveDisclosureEngine {
  disclose(knowledge: Record<string, any>, policy: DisclosurePolicy): PartialDisclosure {
    if (!isObj(knowledge) || !Object.keys(knowledge).length) throw new Error('knowledge must be a non-empty object');
    const keys = Object.keys(knowledge).sort(cmpCodePoints);
    const salts = new Map<string, string>();
    for (const k of keys) salts.set(k, toHex(randomBytes(16)));
    const { root, levels } = build(keys.map((k) => leaf(k, knowledge[k], salts.get(k)!)));
    const disclosed: Record<string, any> = {};
    const outSalts: Record<string, string> = {};
    const proofs: PartialDisclosure['proofs'] = {};
    let redacted = 0;
    const pol = defaultPolicy(policy);
    keys.forEach((k, idx) => {
      const flag = FLAG_FIELDS.get(k);
      const hidden = pol.redactFields.includes(k) || (flag !== undefined && !pol[flag]);
      if (hidden) { redacted++; return; }
      setOwn(disclosed, k, knowledge[k]);
      setOwn(outSalts, k, salts.get(k)!);
      setOwn(proofs, k, { index: idx, path: path(levels, idx) });
    });
    return {
      disclosed, commitmentHash: toHex(root), redactedCount: redacted, policy: pol.name ?? 'custom',
      salts: outSalts, proofs, leafCount: keys.length,
    };
  }

  /** True iff disclosed field `key` is consistent with the commitment. */
  static verifyField(partial: PartialDisclosure, key: string): boolean {
    try {
      if (!Object.prototype.hasOwnProperty.call(partial.disclosed, key)) return false;
      const own = (o: unknown) => (isObj(o) && Object.hasOwn(o, key) ? o[key] : undefined);
      const proof = own(partial.proofs);
      const salt = own(partial.salts);
      if (!proof || typeof salt !== 'string') return false;
      let cur = leaf(key, partial.disclosed[key], salt);
      if (!(proof.index >= 0 && proof.index < partial.leafCount)) return false;
      for (const [side, h] of proof.path) {
        if (side !== 'L' && side !== 'R') return false;
        const sib = fromHex(h);
        cur = side === 'L' ? node(sib, cur) : node(cur, sib);
      }
      return timingSafeEqualStr(toHex(cur), partial.commitmentHash);
    } catch {
      return false;
    }
  }

  verifyAll(partial: PartialDisclosure): boolean {
    return Object.keys(partial.disclosed).every((k) => SelectiveDisclosureEngine.verifyField(partial, k));
  }
}
