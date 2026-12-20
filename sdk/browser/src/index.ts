/**
 * @ocp/browser — OCP Ethics for browser-based agents.
 * Works with the W3C WebMCP API for in-browser agent deployment.
 *
 * Every outbound knowledge share is validated LOCALLY by the real EVL pipeline
 * from `@ocp/ethics` (prohibited-use scan, consent, autonomy gate, bias,
 * synthetic label, cascade breaker) and logged to an in-memory EAL before any
 * network call is made. A rejected message is never sent.
 *
 * Usage:
 *   import { OCPBrowserAgent, BrowserIdentity } from '@ocp/browser';
 *   const identity = await BrowserIdentity.generate();          // optional
 *   const agent = new OCPBrowserAgent({
 *     registryUrl: 'https://registry.example/ocp/v1',
 *     identity,
 *     consentVerifier: async (token) => myIssuerKeys.verify(token),  // required for regulated domains
 *   });
 *   const result = await agent.shareKnowledge({ content: '...' }, 'did:ocp:...', { domains: ['research'] });
 *   if (!result.sent) console.warn(result.evl.code, result.evl.reason);
 */
import {
  CascadeCircuitBreaker, ConsentManager, EAL, EVL, EVLMode, PUR, asciiStrip, canonicalJson, randomUUID,
  registryUrlProblem, tokenToWire, utf8,
} from '@ocp/ethics';
import type { ApprovalVerifier, ConsentToken, ConsentVerifier, EVLResult } from '@ocp/ethics';
import { BrowserIdentity } from './identity.js';
import type { IdentityProof } from './identity.js';

export { BrowserIdentity } from './identity.js';
export type { IdentityAlgorithm, IdentityProof } from './identity.js';

export const DEFAULT_TIMEOUT_MS = 10_000;

export type BrowserEvlMode = 'minimal' | 'standard' | 'full';

export interface OCPBrowserConfig {
  /** https URL (http only for localhost / 127.0.0.1 / ::1). */
  registryUrl: string;
  /** Without `identity` a random, unauthenticated session id is generated. */
  agentId?: string;
  /** Default 'standard'. A declared message risk tier can only escalate it. */
  evlMode?: BrowserEvlMode;
  /** Per-request timeout (default 10s). */
  timeoutMs?: number;
  /** Optional key binding of the agent identity; messages then carry an `identity_proof`. */
  identity?: BrowserIdentity;
  /**
   * Verifies consent token signatures. Browsers carry no trust roots, so
   * without a verifier every consent token is rejected (fail closed) and
   * regulated-domain messages cannot be sent.
   */
  consentVerifier?: ConsentVerifier;
  /** Verifies human approvals for physical-actuator tasks (fail closed when absent). */
  approvalVerifier?: ApprovalVerifier;
  strictBias?: boolean;
  /** Custom fetch (tests, proxies). Defaults to globalThis.fetch. */
  fetch?: typeof fetch;
}

/** Ethics inputs for a share; `domains`/`tags` drive consent and PUR decisions. */
export interface ShareOptions {
  domains?: string[];
  tags?: string[];
  consentTokens?: Array<ConsentToken | Record<string, unknown>>;
  consentSubject?: string;
  riskTier?: 'unacceptable' | 'high' | 'limited' | 'minimal';
  biasDisclosure?: Record<string, unknown>;
  syntheticContent?: Record<string, unknown>;
  /**
   * Human approval record. It must carry BOTH `message_id` and `task_hash`
   * (see `OCPBrowserAgent.taskHash`) and be signed over
   * (message_id, task_hash, approver_id, approved_at). Because the approval
   * binds to the message id, supply the same `messageId` below.
   */
  humanApproval?: Record<string, unknown>;
  /** Use this message id instead of a random one (needed to bind a human approval to the message). */
  messageId?: string;
}

export interface ShareResult {
  /** True iff the message passed local EVL and the registry accepted it (HTTP 2xx). */
  sent: boolean;
  messageId: string;
  evl: EVLResult;
  /** Registry response body (only when sent). */
  response?: unknown;
}

export class OCPHttpError extends Error {
  constructor(readonly status: number, statusText: string, readonly body: string) {
    super(`OCP registry request failed: ${status} ${statusText}`);
    this.name = 'OCPHttpError';
  }
}

export class OCPTimeoutError extends Error {
  constructor(url: string, ms: number) {
    super(`OCP registry request timed out after ${ms}ms: ${url}`);
    this.name = 'OCPTimeoutError';
  }
}

export interface WebMCPRegistration {
  registered: boolean;
  /** Present when `registered` is false. */
  reason?: string;
}

/** Normalise and validate a registry URL (https only, except loopback). */
export function validateRegistryUrl(url: string): string {
  if (typeof url !== 'string' || !url.trim()) throw new Error('registryUrl is required');
  const problem = registryUrlProblem(url.trim());
  if (problem) throw new Error(problem);
  const u = new URL(url.trim());
  if (u.search || u.hash) throw new Error('registryUrl must not contain a query string or fragment');
  return u.href.replace(/\/+$/, '');
}

function strList(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

/** Throws on NaN / +-Infinity anywhere in `v`: JSON would silently turn them into null and hide them from the EVL. */
function assertFiniteNumbers(v: unknown, path = 'insight', depth = 0): void {
  if (depth > 100) throw new Error(`${path}: nesting too deep`);
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error(`${path} is not a finite number (NaN/Infinity cannot be sent as JSON)`);
  } else if (Array.isArray(v)) {
    v.forEach((x, i) => assertFiniteNumbers(x, `${path}[${i}]`, depth + 1));
  } else if (v && typeof v === 'object') {
    for (const [k, x] of Object.entries(v)) assertFiniteNumbers(x, `${path}.${k}`, depth + 1);
  }
}

function nonEmpty(name: string, v: unknown): string {
  if (typeof v !== 'string' || !v.trim()) throw new Error(`${name} must be a non-empty string`);
  return v;
}

export class OCPBrowserAgent {
  readonly registryUrl: string;
  readonly agentId: string;
  readonly evlMode: BrowserEvlMode;
  readonly timeoutMs: number;
  /** Local audit log of every EVL decision (in memory, session scoped). */
  readonly eal: EAL;
  readonly evl: EVL;
  private readonly identity?: BrowserIdentity;
  private readonly fetchImpl?: typeof fetch;

  constructor(config: OCPBrowserConfig) {
    this.registryUrl = validateRegistryUrl(config?.registryUrl);
    this.evlMode = config.evlMode ?? 'standard';
    if (!['minimal', 'standard', 'full'].includes(this.evlMode)) throw new Error(`unknown evlMode: ${String(this.evlMode)}`);
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!(this.timeoutMs > 0) || !Number.isFinite(this.timeoutMs)) throw new Error('timeoutMs must be a positive number');
    this.identity = config.identity;
    if (config.identity) {
      if (config.agentId !== undefined && config.agentId !== config.identity.agentId) {
        throw new Error('agentId does not match the identity key (ids are derived from the public key)');
      }
      this.agentId = config.identity.agentId;
    } else {
      this.agentId = config.agentId ?? `did:ocp:browser:${randomUUID()}`;
    }
    this.fetchImpl = config.fetch;

    const pur = new PUR();
    pur.loadDefaults();
    const consentMgr = new ConsentManager({ verifier: config.consentVerifier });
    this.eal = new EAL(this.agentId);
    this.evl = new EVL({
      pur, eal: this.eal, consentMgr,
      cascadeBreaker: new CascadeCircuitBreaker(),
      mode: EVLMode.fromName(this.evlMode),
      strictBias: config.strictBias ?? false,
      approvalVerifier: config.approvalVerifier,
    });
  }

  // ------------------------------------------------------------ transport

  private async request(path: string, body: unknown): Promise<unknown> {
    const url = `${this.registryUrl}${path}`;
    const f = this.fetchImpl ?? globalThis.fetch;
    if (typeof f !== 'function') throw new Error('fetch is not available in this environment');
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      const resp = await f(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(body),
        signal: ctrl.signal,
        credentials: 'omit',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
      });
      if (!resp.ok) {
        let text = '';
        try { text = (await resp.text()).slice(0, 500); } catch { /* ignore */ }
        throw new OCPHttpError(resp.status, resp.statusText, text);
      }
      if (resp.status === 204) return null;
      return await resp.json();
    } catch (e) {
      if (ctrl.signal.aborted) throw new OCPTimeoutError(url, this.timeoutMs);
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }

  async discover(domain: string): Promise<any[]> {
    nonEmpty('domain', domain);
    const out = await this.request('/registry/discover', { domains: [domain] });
    if (!Array.isArray(out)) throw new Error('unexpected registry response: expected an array');
    return out;
  }

  async bond(peerId: string): Promise<any> {
    nonEmpty('peerId', peerId);
    return this.request('/bonds', { requester: this.agentId, responder: peerId });
  }

  // ------------------------------------------------------------ messages

  /** Build the OCP message with metadata.tags/domains/ethics derived from the insight and options. */
  buildMessage(insight: unknown, receiverId: string, options: ShareOptions = {}): Record<string, any> {
    nonEmpty('receiverId', receiverId);
    const payload: Record<string, any> = typeof insight === 'string'
      ? { content: insight }
      : insight && typeof insight === 'object' && !Array.isArray(insight)
        ? (assertFiniteNumbers(insight), JSON.parse(JSON.stringify(insight)))
        : (() => { throw new Error('insight must be an object or string'); })();

    // Domains/tags come from BOTH the insight and the options, so regulated
    // domains can never be hidden from the EVL by using a different field.
    const domains = new Set<string>([
      ...strList(options.domains), ...strList(payload.domains),
      ...(typeof payload.domain === 'string' ? [payload.domain] : []),
    ].map((d) => asciiStrip(d)).filter(Boolean)); // ASCII-only strip, same as the EVL's tag normalisation
    const tags = new Set<string>([...strList(options.tags), ...strList(payload.tags), ...domains]);

    const ethics: Record<string, any> = {};
    if (options.consentTokens?.length) {
      ethics.consent_tokens = options.consentTokens.map((t) => tokenToWire(t as ConsentToken));
    }
    if (options.consentSubject) ethics.consent_subject = options.consentSubject;
    if (options.riskTier) ethics.risk_tier = options.riskTier;
    if (options.biasDisclosure) ethics.bias_disclosure = options.biasDisclosure;
    if (options.syntheticContent) ethics.synthetic_content = options.syntheticContent;
    if (options.humanApproval) ethics.human_approval = options.humanApproval;

    return {
      ocp_version: '1.0',
      message_id: options.messageId !== undefined ? nonEmpty('messageId', options.messageId) : `msg-${randomUUID()}`,
      sender: { agent_id: this.agentId },
      receiver: { agent_id: receiverId },
      message_type: 'knowledge_share',
      payload,
      metadata: { tags: [...tags], domains: [...domains], ethics },
    };
  }

  /**
   * `task_hash` a human approval must carry for this share (SHA3-256 of
   * message_type + payload). Throws if the payload has non-integer numbers:
   * those cannot be approval-bound (see `EVL.taskHash`).
   */
  taskHash(insight: unknown, receiverId: string, options: ShareOptions = {}): string {
    return EVL.taskHash(this.buildMessage(insight, receiverId, options));
  }

  /** Canonical bytes a human approval signature must cover. */
  static approvalSigningBytes(approval: Record<string, unknown>): Uint8Array {
    return EVL.approvalSigningBytes(approval);
  }

  /**
   * Validate locally with the real EVL; send only on PASS. Never throws for an
   * ethics rejection (inspect `result.evl`); transport failures throw
   * OCPHttpError / OCPTimeoutError.
   */
  async shareKnowledge(insight: unknown, receiverId: string, options: ShareOptions = {}): Promise<ShareResult> {
    const message = this.buildMessage(insight, receiverId, options);
    const evl = await this.evl.validate(message);
    if (evl.status !== 'PASS') return { sent: false, messageId: message.message_id, evl };

    if (this.identity) {
      const proof: IdentityProof = await this.identity.prove(utf8(canonicalJson(message)));
      message.identity_proof = proof;
    }
    const response = await this.request('/messages', message);
    return { sent: true, messageId: message.message_id, evl, response };
  }

  // ------------------------------------------------------------ WebMCP

  /**
   * Register as a WebMCP tool. Returns `{registered:false, reason}` (or throws
   * when `throwOnFailure`) if no WebMCP API is present or registration fails;
   * it never silently does nothing.
   */
  registerWithWebMCP(options: { throwOnFailure?: boolean } = {}): WebMCPRegistration {
    const g = globalThis as any;
    const host = typeof g.ai?.registerTool === 'function' ? g.ai
      : typeof g.navigator?.modelContext?.registerTool === 'function' ? g.navigator.modelContext
        : null;
    const fail = (reason: string): WebMCPRegistration => {
      if (options.throwOnFailure) throw new Error(`WebMCP registration failed: ${reason}`);
      return { registered: false, reason };
    };
    if (!host) return fail('no WebMCP API found (globalThis.ai.registerTool / navigator.modelContext.registerTool)');
    try {
      host.registerTool({
        name: 'ocp_share_knowledge',
        description: 'Share knowledge through OCP with local ethics validation',
        parameters: {
          type: 'object',
          properties: {
            domain: { type: 'string' }, insight: { type: 'string' }, receiver: { type: 'string' },
            consent_tokens: { type: 'array', items: { type: 'object' } },
          },
          required: ['domain', 'insight', 'receiver'],
        },
        handler: async (params: any) => this.shareKnowledge(
          { content: nonEmpty('insight', params?.insight), domain: nonEmpty('domain', params?.domain) },
          nonEmpty('receiver', params?.receiver),
          { domains: [params.domain], consentTokens: Array.isArray(params.consent_tokens) ? params.consent_tokens : undefined },
        ),
      });
    } catch (e) {
      return fail(e instanceof Error ? e.message : String(e));
    }
    return { registered: true };
  }
}
