import * as nodeCrypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  CascadeCircuitBreaker, ConsentManager, ConsentToken, EAL, EVL, EVLConfig, PUR,
  consentSigningBytes, EVLMode,
} from '../src/index';

export const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

export function keypair() {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('ed25519');
  return {
    sign: (bytes: Uint8Array): string => hex(nodeCrypto.sign(null, bytes, privateKey)),
    verify: (bytes: Uint8Array, sigHex: string): boolean => {
      try { return nodeCrypto.verify(null, bytes, publicKey, Buffer.from(sigHex, 'hex')); } catch { return false; }
    },
  };
}

export function loadJson(...parts: string[]): any {
  const candidates = [
    path.resolve(process.cwd(), ...parts),
    path.resolve(__dirname, '..', '..', ...parts),
  ];
  for (const c of candidates) if (fs.existsSync(c)) return JSON.parse(fs.readFileSync(c, 'utf-8'));
  throw new Error(`fixture not found: ${parts.join('/')}`);
}

export function loadVectors(): any {
  return loadJson('..', 'test-vectors', 'eal_vectors.json');
}

export function iso(offsetMs = 0): string {
  return new Date(Date.now() + offsetMs).toISOString();
}

export interface Rig {
  evl: EVL;
  eal: EAL;
  pur: PUR;
  consent: ConsentManager;
  issuer: ReturnType<typeof keypair>;
  human: ReturnType<typeof keypair>;
  breaker: CascadeCircuitBreaker;
  token: (scope: string, extra?: Partial<ConsentToken> & Record<string, unknown>) => ConsentToken;
}

export function rig(over: Partial<EVLConfig> = {}): Rig {
  const issuer = keypair();
  const human = keypair();
  const consent = new ConsentManager({
    verifier: (t) => issuer.verify(consentSigningBytes(t), t.signature),
  });
  const pur = new PUR();
  pur.loadDefaults();
  const eal = new EAL('did:ocp:testnet:node-test');
  const breaker = new CascadeCircuitBreaker();
  const evl = new EVL({
    pur, eal, consentMgr: consent, cascadeBreaker: breaker, mode: EVLMode.full(),
    approvalVerifier: (bytes, sig, approver) => approver === 'human-1' && human.verify(bytes, sig),
    ...over,
  });
  const token = (scope: string, extra: Record<string, unknown> = {}) => {
    const t = consent.issue({
      scope, basis: 'patient_consent', reference: 'ref', expiresAt: iso(3600_000),
      issuer: 'did:ocp:testnet:eab', signer: (b) => issuer.sign(b),
      // EVL always supplies the receiver as expected audience (as in Python), so tokens are audience-bound
      audience: 'did:ocp:testnet:b', ...(extra as any),
    });
    return t;
  };
  return { evl, eal, pur, consent, issuer, human, breaker, token };
}

export function message(over: Record<string, any> = {}): any {
  const base: any = {
    message_id: 'msg-' + Math.random().toString(16).slice(2),
    message_type: 'knowledge_share',
    sender: { agent_id: 'did:ocp:testnet:a' },
    receiver: { agent_id: 'did:ocp:testnet:b' },
    payload: {},
    metadata: { tags: [], ethics: {} },
  };
  return { ...base, ...over };
}
