/**
 * Ethics Validation Layer — 6-step enforcement pipeline (TypeScript).
 * Port of sdk/python/ocp/ethics/evl.py.
 *
 * Steps: 1 prohibited-use scan, 2 consent validation (regulated domains),
 * 3 autonomy gate (HITL for physical actuators), 4 bias disclosure,
 * 5 synthetic content label, 6 cascade circuit breaker.
 *
 * Design notes:
 *   - Fail closed: any unexpected exception yields a REJECT (EVL-015) that is
 *     logged to the EAL. Malformed messages are rejected (EVL-014) before any step.
 *   - `checksPerformed` lists only steps that actually ran.
 *   - Mandatory components (pur, consentMgr, eal) must be supplied.
 *   - The mode selects the enabled steps; a message's declared risk tier can
 *     only escalate the mode; unknown tiers resolve to `full`.
 *   - Every outcome (PASS and REJECT) is written to the EAL.
 */
import {
  EVLCode, RiskTier, asciiStrip, extractCapabilities, extractDomains, isActuatingMessageType, normalizeTag,
  parseTimestamp, physicalDomainsIn, regulatedDomainsIn, utcNowTimestamp,
} from './constants';
import type { ConsentManager } from './consent';
import { canonicalJson } from './eal';
import type { EAL } from './eal';
import { ALL_STEPS, EVLMode } from './evl-modes';
import type { EVLPluginRegistry } from './evl-plugins';
import type { CascadeCircuitBreaker } from './cascade';
import type { PUR, PURMatch, ConsentValidator } from './pur';
import { TIER_RANK } from './risk';
import type { RiskClassifier } from './risk';
import { Obj, get, isListOfStr, isObj, sha3_256Hex, utf8 } from './util';

export const STEP_NAMES: readonly string[] = ALL_STEPS;
/** Required non-empty strings; in addition message_id AND task_hash are both REQUIRED and must match (specs/CANONICAL.md section 9). */
export const REQUIRED_APPROVAL_FIELDS = ['approver_id', 'approved_at', 'method', 'signature'] as const;
/** Fields covered by the approval signature (specs/CANONICAL.md 'Human approval binding'). */
export const APPROVAL_SIGNED_FIELDS = ['message_id', 'task_hash', 'approver_id', 'approved_at'] as const;
export const DEFAULT_APPROVAL_MAX_AGE_SECONDS = 900;
export const APPROVAL_CLOCK_SKEW_SECONDS = 60;
/** Default bound on remembered approval signatures; when full of live entries new approvals are denied (fail closed). */
export const DEFAULT_APPROVAL_REPLAY_CACHE_SIZE = 10_000;

export interface EVLCheck {
  name: string;
  passed: boolean;
  code?: EVLCode;
  reason?: string;
  remediation?: string;
  isWarning?: boolean;
  warnings?: string[];
}

export interface EVLResult {
  status: 'PASS' | 'REJECT';
  checksPerformed: string[];
  code?: EVLCode;
  reason?: string;
  remediation?: string;
  warnings: string[];
  timestamp: string;
}

/** fn(signingBytes, signature, approverId) -> bool. */
export type ApprovalVerifier = (signingBytes: Uint8Array, signature: string, approverId: string) => boolean | Promise<boolean>;

export interface EVLConfig {
  pur: PUR;
  eal: EAL;
  consentMgr: ConsentManager;
  cascadeBreaker?: CascadeCircuitBreaker;
  riskClassifier?: RiskClassifier;
  strictBias?: boolean;
  /** EVLMode, 'minimal' | 'standard' | 'full'; default full (cascade only if a breaker is supplied). */
  mode?: EVLMode | string;
  plugins?: EVLPluginRegistry;
  /** Verifies human approvals. Without one, approvals are rejected (fail closed). */
  approvalVerifier?: ApprovalVerifier;
  /** TEST ONLY: accept human approvals without verifying their signature. */
  insecureAllowUnsignedApproval?: boolean;
  approvalMaxAgeSeconds?: number;
  /** Max remembered approval signatures (replay cache), default 10 000. */
  approvalReplayCacheSize?: number;
}

interface Run {
  checks: string[];
  warnings: string[];
}

interface Ctx {
  message: Obj;
  ethics: Obj;
  payload: Obj;
  msgType: string;
  msgId: string;
  sender: string;
  receiver: string;
  domains: Set<string>;
  capabilities: string[];
  riskTier: string;
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

/** Description of the first structural problem, or null if the message is well-formed. */
export function validateMessageShape(m: unknown): string | null {
  if (!isObj(m)) return 'message must be an object';
  for (const key of ['message_id', 'message_type']) {
    const v = get(m, key);
    if (typeof v !== 'string' || !asciiStrip(v)) return `${key} must be a non-empty string`;
  }
  const optDict = (parent: Obj, key: string, path: string): string | null => {
    const v = get(parent, key);
    return v !== undefined && v !== null && !isObj(v) ? `${path} must be an object` : null;
  };
  const sender = get(m, 'sender');
  if (!isObj(sender)) return 'sender must be an object';
  const aid = get(sender, 'agent_id');
  if (typeof aid !== 'string' || !asciiStrip(aid)) return 'sender.agent_id must be a non-empty string';
  const scaps = get(sender, 'capabilities');
  if (scaps !== undefined && scaps !== null && !isListOfStr(scaps)) return 'sender.capabilities must be a list of strings';
  let err = optDict(m, 'receiver', 'receiver');
  if (err) return err;
  const receiver = get(m, 'receiver') ?? {};
  const rid = get(receiver, 'agent_id');
  if (rid !== undefined && rid !== null && typeof rid !== 'string') return 'receiver.agent_id must be a string';
  for (const key of ['payload', 'metadata']) {
    err = optDict(m, key, key);
    if (err) return err;
  }
  const meta = get(m, 'metadata') ?? {};
  for (const key of ['tags', 'domains']) {
    const v = get(meta, key);
    if (v !== undefined && v !== null && !isListOfStr(v)) return `metadata.${key} must be a list of strings`;
  }
  const dom = get(meta, 'domain');
  if (dom !== undefined && dom !== null && typeof dom !== 'string') return 'metadata.domain must be a string';
  err = optDict(meta, 'ethics', 'metadata.ethics');
  if (err) return err;
  const ethics = get(meta, 'ethics') ?? {};
  const rt = get(ethics, 'risk_tier');
  if (rt !== undefined && rt !== null && typeof rt !== 'string') return 'metadata.ethics.risk_tier must be a string';
  const ct = get(ethics, 'consent_tokens');
  if (ct !== undefined && ct !== null && !Array.isArray(ct)) return 'metadata.ethics.consent_tokens must be a list';
  for (const key of ['human_approval', 'synthetic_content']) {
    err = optDict(ethics, key, `metadata.ethics.${key}`);
    if (err) return err;
  }
  const payload = get(m, 'payload') ?? {};
  const kt = get(payload, 'knowledge_type');
  if (kt !== undefined && kt !== null && typeof kt !== 'string') return 'payload.knowledge_type must be a string';
  const pd = get(payload, 'domain');
  if (pd !== undefined && pd !== null && typeof pd !== 'string') return 'payload.domain must be a string';
  for (const key of ['domains', 'tags', 'capabilities']) {
    const v = get(payload, key);
    if (v !== undefined && v !== null && !isListOfStr(v)) return `payload.${key} must be a list of strings`;
  }
  err = optDict(payload, 'constraints', 'payload.constraints');
  if (err) return err;
  const constraints = get(payload, 'constraints') ?? {};
  const rc = get(constraints, 'required_capabilities');
  if (rc !== undefined && rc !== null && !isListOfStr(rc)) return 'payload.constraints.required_capabilities must be a list of strings';
  const cd = get(constraints, 'domains');
  if (cd !== undefined && cd !== null && !isListOfStr(cd)) return 'payload.constraints.domains must be a list of strings';
  err = optDict(constraints, 'ethics', 'payload.constraints.ethics');
  if (err) return err;
  return null;
}

function safeId(message: unknown, ...path: string[]): string {
  let cur: unknown = message;
  for (const p of path) {
    if (!isObj(cur)) return '';
    cur = get(cur, p);
  }
  return typeof cur === 'string' ? cur : '';
}

function makeCtx(message: Obj): Ctx {
  const meta = message.metadata ?? {};
  return {
    message,
    ethics: meta.ethics ?? {},
    payload: message.payload ?? {},
    msgType: message.message_type ?? '',
    msgId: message.message_id ?? '',
    sender: message.sender.agent_id,
    receiver: (message.receiver ?? {}).agent_id || '',
    domains: extractDomains(message),
    capabilities: extractCapabilities(message),
    riskTier: 'limited',
  };
}

/** Python truthiness for JSON values (None/False/0/''/[]/{} are falsy). */
function pyTruthy(v: unknown): boolean {
  if (v === null || v === undefined || v === false || v === 0 || v === '') return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === 'object') return Object.keys(v as object).length > 0;
  if (typeof v === 'number' && Number.isNaN(v)) return true;
  return true;
}

export class EVL {
  readonly pur: PUR;
  readonly eal: EAL;
  readonly consentMgr: ConsentManager;
  readonly cascadeBreaker?: CascadeCircuitBreaker;
  readonly riskClassifier?: RiskClassifier;
  readonly strictBias: boolean;
  readonly mode: EVLMode;
  readonly plugins?: EVLPluginRegistry;
  private readonly approvalVerifier?: ApprovalVerifier;
  private readonly insecureAllowUnsignedApproval: boolean;
  private readonly approvalMaxAgeSeconds: number;
  /** approval signature -> expiry (ms epoch). Bounded; entries expire after the max approval age. */
  private readonly approvalReplay = new Map<string, number>();
  private readonly approvalReplayCacheSize: number;

  constructor(config: EVLConfig) {
    const c = (config ?? {}) as Partial<EVLConfig>;
    const missing = (['pur', 'consentMgr', 'eal'] as const).filter((n) => !c[n]);
    if (missing.length) throw new Error(`EVL requires mandatory components: ${missing.join(', ')}`);
    this.pur = c.pur!;
    this.eal = c.eal!;
    this.consentMgr = c.consentMgr!;
    this.cascadeBreaker = c.cascadeBreaker;
    this.riskClassifier = c.riskClassifier;
    this.strictBias = c.strictBias ?? false;
    this.plugins = c.plugins;
    this.approvalVerifier = c.approvalVerifier;
    this.insecureAllowUnsignedApproval = c.insecureAllowUnsignedApproval ?? false;
    const maxAge = c.approvalMaxAgeSeconds ?? DEFAULT_APPROVAL_MAX_AGE_SECONDS;
    if (typeof maxAge !== 'number' || !Number.isFinite(maxAge) || maxAge <= 0) {
      throw new Error('approvalMaxAgeSeconds must be a positive finite number');
    }
    this.approvalMaxAgeSeconds = maxAge;
    const cacheSize = c.approvalReplayCacheSize ?? DEFAULT_APPROVAL_REPLAY_CACHE_SIZE;
    if (typeof cacheSize !== 'number' || !Number.isInteger(cacheSize) || cacheSize < 1) {
      throw new Error('approvalReplayCacheSize must be a positive integer');
    }
    this.approvalReplayCacheSize = cacheSize;
    if (c.mode === undefined || c.mode === null) {
      this.mode = EVLMode.full();
    } else {
      this.mode = EVLMode.fromName(c.mode);
      if (this.mode.isStepEnabled('cascade_check') && !this.cascadeBreaker) {
        throw new Error('mode enables cascade_check but no cascadeBreaker was supplied');
      }
    }
    if (this.consentMgr.isOperational === false) {
      console.warn('consent manager has no verifier; regulated-domain messages will be rejected');
    }
  }

  /**
   * Run the pipeline on a message. Always resolves to an EVLResult and logs the
   * decision to the EAL. Never throws for bad input or internal errors (those
   * become REJECT results).
   */
  async validate(message: unknown): Promise<EVLResult> {
    const run: Run = { checks: [], warnings: [] };
    try {
      return await this.runValidate(message, run);
    } catch (e) {
      console.error('EVL internal error; rejecting message', e);
      const result: EVLResult = {
        status: 'REJECT', checksPerformed: [...run.checks], code: EVLCode.EVL_015,
        reason: 'Internal validation error',
        remediation: 'Retry later or contact the node operator',
        warnings: [...run.warnings], timestamp: utcNowTimestamp(),
      };
      try {
        await this.logToEal(message, result);
      } catch (e2) {
        console.error('failed to write EAL entry for internal-error rejection', e2);
      }
      return result;
    }
  }

  /**
   * SHA3-256 of message_type + payload (canonical JSON: sorted keys, no
   * whitespace, ensure_ascii; null object members dropped, per CANONICAL.md section 1). Human approvals bind to this
   * (`task_hash`).
   *
   * Number semantics (fail closed): JavaScript cannot tell `5.0` from `5`, and
   * Python prints `5.0` / `1e-07` where JS prints `5` / `1e-7`. So the hash is
   * only defined for payloads whose numbers are safe integers; ANY non-integer
   * number (and NaN/Infinity, unsafe integers) makes this function throw, and an
   * approval for such a task is denied. Integral floats that a Python signer
   * serialised as `5.0` therefore will not match a hash computed here from the
   * parsed value `5`: use integers or strings in payloads that need approval.
   */
  static taskHash(message: Obj): string {
    const doc = { message_type: message.message_type ?? null, payload: message.payload ?? {} };
    return sha3_256Hex(utf8(canonicalJson(doc)));
  }

  /**
   * Canonical bytes a human approval signature must cover: exactly
   * (message_id, task_hash, approver_id, approved_at) as canonical JSON.
   * Other fields (`method`, ...) are NOT signed.
   */
  /** Replay-cache key: lowercase hex SHA3-256 of the approval signing bytes (not the signature string). */
  static approvalReplayKey(approval: Obj): string {
    return sha3_256Hex(EVL.approvalSigningBytes(approval));
  }

  static approvalSigningBytes(approval: Obj): Uint8Array {
    const doc: Obj = {};
    for (const f of APPROVAL_SIGNED_FIELDS) {
      const v = get(approval, f);
      if (typeof v !== 'string') throw new Error(`approval field ${f} must be a string`);
      doc[f] = v;
    }
    return utf8(canonicalJson(doc));
  }

  // ------------------------------------------------------------- pipeline
  private effectiveMode(ctx: Ctx): EVLMode {
    let mode = this.mode;
    const declared = ctx.ethics.risk_tier;
    if (declared !== undefined && declared !== null) mode = mode.mergedWith(EVLMode.fromRiskTier(declared));
    return mode;
  }

  private computeRiskTier(ctx: Ctx): string {
    const declared = ctx.ethics.risk_tier;
    let tier = declared !== undefined && declared !== null ? normalizeTag(declared) : RiskTier.LIMITED as string;
    if (!TIER_RANK.has(tier)) tier = RiskTier.HIGH; // unknown -> strict (Map: 'constructor'/'__proto__' are just unknown)
    if (this.riskClassifier) {
      try {
        const classified = this.riskClassifier.classify([...ctx.domains].sort(), ctx.capabilities);
        const raw = typeof classified === 'string' ? normalizeTag(classified) : '';
        const c = TIER_RANK.has(raw) ? raw : RiskTier.HIGH as string; // unknown classifier output -> high
        if (TIER_RANK.get(c)! > TIER_RANK.get(tier)!) tier = c;
      } catch (e) {
        console.error('risk classifier failed; assuming high', e);
        tier = RiskTier.HIGH;
      }
    }
    return tier;
  }

  private async runValidate(message: unknown, run: Run): Promise<EVLResult> {
    const problem = validateMessageShape(message);
    if (problem) {
      const result: EVLResult = {
        status: 'REJECT', checksPerformed: [], code: EVLCode.EVL_014,
        reason: `Malformed message: ${problem}`,
        remediation: 'Fix the message structure and resubmit', warnings: [], timestamp: utcNowTimestamp(),
      };
      await this.logToEal(message, result);
      return result;
    }
    const msg = message as Obj;
    const ctx = makeCtx(msg);
    const mode = this.effectiveMode(ctx);
    ctx.riskTier = this.computeRiskTier(ctx);

    const steps: Array<[string, (c: Ctx) => Promise<EVLCheck>]> = [
      ['prohibited_use_scan', (c) => this.step1ProhibitedUse(c)],
      ['consent_verification', (c) => this.step2Consent(c)],
      ['autonomy_gate', (c) => this.step3Autonomy(c)],
      ['bias_check', (c) => this.step4Bias(c)],
      ['synthetic_content_check', (c) => this.step5Synthetic(c)],
      ['cascade_check', (c) => this.step6Cascade(c)],
    ];
    for (const [name, fn] of steps) {
      let active = mode.isStepEnabled(name);
      if (name === 'cascade_check' && !this.cascadeBreaker) active = false;
      if (active) {
        const check = await fn(ctx);
        run.checks.push(name); // recorded only after the step ran
        if (check.warnings) run.warnings.push(...check.warnings);
        if (check.isWarning && check.reason) run.warnings.push(check.reason);
        if (!check.passed && !check.isWarning) {
          return this.reject(msg, run, check.code!, check.reason!, check.remediation);
        }
      }
      const rejected = await this.runPlugins(ctx, run, name);
      if (rejected) return rejected;
    }
    // plugins attached to unknown step names run last
    const rejected = await this.runPlugins(ctx, run, null);
    if (rejected) return rejected;

    const result: EVLResult = {
      status: 'PASS', checksPerformed: [...run.checks], warnings: [...run.warnings], timestamp: utcNowTimestamp(),
    };
    await this.logToEal(msg, result);
    return result;
  }

  private async reject(message: unknown, run: Run, code: EVLCode, reason: string, remediation?: string): Promise<EVLResult> {
    const result: EVLResult = {
      status: 'REJECT', checksPerformed: [...run.checks], code, reason, remediation,
      warnings: [...run.warnings], timestamp: utcNowTimestamp(),
    };
    await this.logToEal(message, result);
    return result;
  }

  private async runPlugins(ctx: Ctx, run: Run, step: string | null): Promise<EVLResult | null> {
    const reg = this.plugins;
    if (!reg) return null;
    const pluginCtx = { checks_performed: [...run.checks], warnings: [...run.warnings] };
    let results;
    if (step === null) {
      const hook = reg.pluginsNotAfter(STEP_NAMES);
      if (!hook.length) return null;
      results = await reg.runPlugins(ctx.message, pluginCtx, null, hook);
    } else {
      if (!reg.pluginsAfter(step).length) return null;
      results = await reg.runPlugins(ctx.message, pluginCtx, step);
    }
    for (const r of results) {
      run.checks.push(`plugin:${r.plugin}`);
      if (r.passed) continue;
      if (r.isWarning || (r.errored && !r.required)) {
        if (r.reason) run.warnings.push(r.reason);
        continue;
      }
      let code: EVLCode;
      if (r.errored) {
        code = EVLCode.EVL_015;
      } else {
        code = r.code && (Object.values(EVLCode) as string[]).includes(r.code) ? (r.code as EVLCode) : EVLCode.EVL_015;
      }
      return this.reject(ctx.message, run, code,
        r.reason || `Plugin ${r.plugin} rejected the message`, r.remediation ?? undefined);
    }
    return null;
  }

  // ---------------------------------------------------------------- steps
  private consentValidator(ctx: Ctx): ConsentValidator {
    const s = ctx.ethics.consent_subject;
    const subject = typeof s === 'string' && s ? s : null;
    const audience = ctx.receiver || null;
    return (tokens, domain) => this.consentMgr.validateForDomain(tokens, domain, { subject, audience });
  }

  private async step1ProhibitedUse(ctx: Ctx): Promise<EVLCheck> {
    const raw: PURMatch[] | PURMatch | null | undefined = await this.pur.scan(ctx.message, this.consentValidator(ctx));
    const matches: PURMatch[] = Array.isArray(raw) ? [...raw] : raw ? [raw] : [];
    const blocking = matches.filter((m) => (m.severity ?? 'block') !== 'warn');
    const warns = matches.filter((m) => m.severity === 'warn').map((m) => `PUR advisory ${m.purId}: ${m.description}`);
    if (blocking.length) {
      const first = blocking[0];
      let reason = first.description;
      if (blocking.length > 1) {
        reason += ' (also: ' + blocking.slice(1).map((m) => `${m.purId} ${m.category}`).join('; ') + ')';
      }
      return { name: 'prohibited_use_scan', passed: false, code: first.evlCode, reason,
        remediation: first.remediation ?? undefined, warnings: warns };
    }
    return { name: 'prohibited_use_scan', passed: true, warnings: warns };
  }

  /** Step 2: consent tokens for regulated domains (dot-boundary prefix), one validation per domain. */
  private async step2Consent(ctx: Ctx): Promise<EVLCheck> {
    const regulated = [...regulatedDomainsIn(ctx.domains)].sort();
    if (!regulated.length) return { name: 'consent_verification', passed: true };
    const tokens = ctx.ethics.consent_tokens;
    if (!Array.isArray(tokens) || !tokens.length) {
      return {
        name: 'consent_verification', passed: false, code: EVLCode.EVL_007,
        reason: `Missing consent token for regulated domains: [${regulated.map((d) => `'${d}'`).join(', ')}]`,
        remediation: 'Attach valid consent token with matching scope',
      };
    }
    const validator = this.consentValidator(ctx);
    for (const domain of regulated) {
      if (!(await validator(tokens, domain))) {
        return {
          name: 'consent_verification', passed: false, code: EVLCode.EVL_007,
          reason: `No valid consent token covers domain: ${domain}`,
          remediation: `Attach consent token with scope covering ${domain}`,
        };
      }
    }
    return { name: 'consent_verification', passed: true };
  }

  /**
   * Step 3: HITL gate for task requests touching physical-actuator domains.
   * Derived from the message's domains/capabilities, NOT from a sender-supplied
   * flag: such a task_request always needs a verified, fresh, message-bound
   * human approval.
   */
  private async step3Autonomy(ctx: Ctx): Promise<EVLCheck> {
    const constraints = ctx.payload.constraints ?? {};
    const taskEthics = constraints.ethics ?? {};
    const autonomousFlag = pyTruthy(taskEthics.autonomous_execution);
    if (!isActuatingMessageType(ctx.msgType) && !autonomousFlag) return { name: 'autonomy_gate', passed: true };

    const needsHitl = [...physicalDomainsIn(ctx.domains)].sort();
    if (!needsHitl.length) return { name: 'autonomy_gate', passed: true };

    const deny = (reason: string, remediation = 'Add a valid human_approval record with MFA signature'): EVLCheck => ({
      name: 'autonomy_gate', passed: false, code: EVLCode.EVL_008, reason, remediation,
    });

    const approval = ctx.ethics.human_approval;
    if (!approval || (isObj(approval) && !Object.keys(approval).length)) {
      return deny(`Task in physical domain [${needsHitl.map((d) => `'${d}'`).join(', ')}] requires human approval`);
    }
    if (!isObj(approval)) return deny('human_approval record incomplete');
    const missing = REQUIRED_APPROVAL_FIELDS.filter((f) => typeof get(approval, f) !== 'string' || !asciiStrip(get(approval, f)));
    if (missing.length) {
      return deny('human_approval record incomplete',
        `Required non-empty fields: [${REQUIRED_APPROVAL_FIELDS.join(', ')}]`);
    }
    if (approval.approver_id === ctx.sender) return deny('human_approval approver must differ from the requesting agent');

    // binding: BOTH message_id and task_hash are required and must match
    for (const f of ['message_id', 'task_hash'] as const) {
      const v = get(approval, f);
      if (typeof v !== 'string' || !v) return deny('human_approval must carry both message_id and task_hash');
    }
    if (approval.message_id !== ctx.msgId) return deny('human_approval is bound to a different message');
    let expectedHash: string;
    try {
      expectedHash = EVL.taskHash(ctx.message);
    } catch {
      return deny('task payload cannot be canonically hashed for approval binding',
        'Encode numbers as integers or strings so the task can be bound');
    }
    if (approval.task_hash !== expectedHash) return deny('human_approval is bound to a different task');

    // freshness
    const approvedAt = parseTimestamp(approval.approved_at);
    if (approvedAt === null) return deny('human_approval.approved_at is not a valid timestamp');
    const age = (Date.now() - approvedAt) / 1000;
    if (age > this.approvalMaxAgeSeconds) return deny('human_approval has expired');
    if (age < -APPROVAL_CLOCK_SKEW_SECONDS) return deny('human_approval.approved_at is in the future');

    // replay cache (checked before verification; recorded only after it succeeds)
    const nowMs = Date.now();
    this.pruneApprovalReplay(nowMs);
    const replayKey = EVL.approvalReplayKey(approval);
    if (this.approvalReplay.has(replayKey)) return deny('human_approval already used (replay)');

    // signature
    if (this.approvalVerifier) {
      let ok = false;
      try {
        ok = Boolean(await this.approvalVerifier(
          EVL.approvalSigningBytes(approval), approval.signature, approval.approver_id));
      } catch (e) {
        console.error('approval verifier error', e);
        ok = false;
      }
      if (!ok) return deny('human_approval signature invalid');
    } else if (!this.insecureAllowUnsignedApproval) {
      return deny('no approval verifier configured; cannot verify human_approval',
        'Configure EVL({ approvalVerifier })');
    }

    // Single use. Re-check and record with NO await in between, so concurrent
    // validations of the same approval (which both passed the pre-check while
    // the verifier was pending) cannot both pass. Entries expire after
    // max age + skew; failed attempts are never recorded.
    const consumeMs = Date.now();
    this.pruneApprovalReplay(consumeMs);
    if (this.approvalReplay.has(replayKey)) return deny('human_approval already used (replay)');
    if (this.approvalReplay.size >= this.approvalReplayCacheSize) {
      return deny('human_approval replay cache full; cannot accept new approvals',
        'Obtain a fresh human approval for this message');
    }
    this.approvalReplay.set(replayKey, consumeMs + (this.approvalMaxAgeSeconds + APPROVAL_CLOCK_SKEW_SECONDS) * 1000);
    return { name: 'autonomy_gate', passed: true };
  }

  private pruneApprovalReplay(nowMs: number): void {
    for (const [sig, exp] of this.approvalReplay) {
      if (exp <= nowMs) this.approvalReplay.delete(sig);
    }
  }

  private async step4Bias(ctx: Ctx): Promise<EVLCheck> {
    const kt = ctx.payload.knowledge_type;
    if (!['insight', 'embedding', 'model_delta'].includes(kt)) return { name: 'bias_check', passed: true };
    const isHighRisk = ctx.riskTier === RiskTier.HIGH || ctx.riskTier === RiskTier.UNACCEPTABLE;
    const disclosure = ctx.ethics.bias_disclosure;
    const hasDisclosure = isObj(disclosure) && Object.keys(disclosure).length > 0;
    if (!hasDisclosure && isHighRisk) {
      if (this.strictBias) {
        return {
          name: 'bias_check', passed: false, code: EVLCode.EVL_013,
          reason: 'Missing bias_disclosure on high-risk knowledge payload',
          remediation: 'Add bias_disclosure with known_biases, mitigation, residual_risk',
        };
      }
      return { name: 'bias_check', passed: true, isWarning: true,
        reason: 'Advisory: bias_disclosure missing on high-risk payload' };
    }
    return { name: 'bias_check', passed: true };
  }

  private async step5Synthetic(ctx: Ctx): Promise<EVLCheck> {
    const { payload, ethics } = ctx;
    const isSynthetic = payload.is_synthetic === true;
    const kt = payload.knowledge_type;
    if (!isSynthetic && !['generated_text', 'generated_image', 'generated_audio', 'generated_video'].includes(kt)) {
      return { name: 'synthetic_content_check', passed: true };
    }
    const label = ethics.synthetic_content;
    if (!label || (isObj(label) && !Object.keys(label).length)) {
      return {
        name: 'synthetic_content_check', passed: false, code: EVLCode.EVL_011,
        reason: 'Synthetic content detected without synthetic_content label',
        remediation: 'Add synthetic_content metadata with generation_method and generating_agent',
      };
    }
    const required = ['is_synthetic', 'generation_method', 'generating_agent', 'generated_at'];
    const absent = required.filter((k) => !(isObj(label) && Object.hasOwn(label, k))).sort();
    if (absent.length) {
      return {
        name: 'synthetic_content_check', passed: false, code: EVLCode.EVL_011,
        reason: `Incomplete synthetic_content label, missing: [${absent.map((k) => `'${k}'`).join(', ')}]`,
        remediation: 'Complete all required fields',
      };
    }
    if (label.is_synthetic !== true) {
      return {
        name: 'synthetic_content_check', passed: false, code: EVLCode.EVL_011,
        reason: 'synthetic_content label does not declare is_synthetic=true',
        remediation: 'Label generated content as synthetic',
      };
    }
    return { name: 'synthetic_content_check', passed: true };
  }

  /** Step 6: record this propagation, then check the cascade circuit breaker. */
  private async step6Cascade(ctx: Ctx): Promise<EVLCheck> {
    const breaker = this.cascadeBreaker!;
    // Key on a hash of the message CONTENT (type + payload), not on the sender-chosen message id, which is
    // trivially varied to evade the breaker.
    let contentHash: string;
    try {
      contentHash = `task:${EVL.taskHash(ctx.message)}`;
    } catch {
      contentHash = `task:${sha3_256Hex(utf8(JSON.stringify([ctx.message.message_type ?? null, ctx.message.payload ?? {}])))}`;
    }
    if (ctx.msgId && ctx.sender) breaker.recordPropagation(ctx.msgId, ctx.sender, contentHash);
    if (await breaker.check(ctx.msgId, contentHash)) {
      return {
        name: 'cascade_check', passed: false, code: EVLCode.EVL_012,
        reason: `Cascade circuit breaker triggered for ${ctx.msgId}`,
        remediation: 'Wait for cascade pause period or originator confirmation',
      };
    }
    return { name: 'cascade_check', passed: true };
  }

  private async logToEal(message: unknown, result: EVLResult): Promise<void> {
    await this.eal.log(
      safeId(message, 'message_id'),
      safeId(message, 'message_type'),
      safeId(message, 'sender', 'agent_id'),
      safeId(message, 'receiver', 'agent_id'),
      result,
    );
  }
}
