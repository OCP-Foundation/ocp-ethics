"""
Ethics Validation Layer (EVL) — 6-step enforcement pipeline.
Ref: OCP Ethics Bible v2.1 §35

Runs in series after PVL:
  Outbound: Application → PVL → EVL → Transport
  Inbound:  Transport → PVL → EVL → Application

Steps:
  1. Prohibited use scan (PUR pattern matching)
  2. Consent token validation (regulated domains)
  3. Autonomy gate (HITL for physical actuators)
  4. Bias disclosure check (advisory for high-risk)
  5. Synthetic content label check
  6. Cascade circuit breaker

Design notes:
  * Fail closed: any unexpected exception yields a REJECT (EVL-015) that is
    logged to the EAL. Malformed messages are rejected (EVL-014) before any step.
  * ``checks_performed`` lists only steps that actually ran.
  * Mandatory components (pur, consent_mgr, eal) must be supplied.
  * Mode (``EVLMode``/name) selects the enabled steps; a message's declared risk
    tier can only escalate the mode, and unknown tiers resolve to ``full``.
"""
from __future__ import annotations
import asyncio
import hashlib
import inspect
import logging
import math
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ocp.ethics.constants import (
    EVLCode, RiskTier, ascii_strip, extract_capabilities, extract_domains, is_actuating_message_type,
    normalize_tag,
    normalize_tags, parse_timestamp, physical_domains_in, regulated_domains_in,
    utc_now_timestamp,
)
from ocp.ethics.evl_modes import EVLMode, ALL_STEPS

logger = logging.getLogger(__name__)

STEP_NAMES = ALL_STEPS
REQUIRED_APPROVAL_FIELDS = ("approver_id", "approved_at", "method", "signature")
DEFAULT_APPROVAL_MAX_AGE_SECONDS = 900
APPROVAL_CLOCK_SKEW_SECONDS = 60
DEFAULT_APPROVAL_REPLAY_CACHE_SIZE = 10_000
APPROVAL_SIGNED_FIELDS = ("message_id", "task_hash", "approver_id", "approved_at")
_TIER_RANK = {"minimal": 0, "limited": 1, "high": 2, "unacceptable": 3}


@dataclass
class EVLResult:
    """Result of EVL validation."""
    status: str  # "PASS" or "REJECT"
    checks_performed: list[str] = field(default_factory=list)
    code: EVLCode | None = None
    reason: str | None = None
    remediation: str | None = None
    warnings: list[str] = field(default_factory=list)
    timestamp: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = utc_now_timestamp()

    def to_dict(self) -> dict:
        d = {
            "status": self.status,
            "checks_performed": list(self.checks_performed),
            "timestamp": self.timestamp,
        }
        if self.code:
            d["code"] = self.code.value
        if self.reason:
            d["reason"] = self.reason
        if self.remediation:
            d["remediation"] = self.remediation
        if self.warnings:
            d["warnings"] = list(self.warnings)
        return d


@dataclass
class EVLCheck:
    """Individual check result within the EVL pipeline."""
    name: str
    passed: bool
    code: EVLCode | None = None
    reason: str | None = None
    remediation: str | None = None
    is_warning: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class _Run:
    checks: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class _Ctx:
    """Type-safe, pre-digested view of a validated message."""

    def __init__(self, message: dict):
        self.message = message
        meta = message.get("metadata") or {}
        self.metadata = meta
        self.ethics = meta.get("ethics") or {}
        self.payload = message.get("payload") or {}
        self.msg_type = message.get("message_type", "")
        self.msg_id = message.get("message_id", "")
        self.sender = message["sender"]["agent_id"]
        self.receiver = (message.get("receiver") or {}).get("agent_id", "") or ""
        self.tags = normalize_tags(meta.get("tags", []))
        self.domains = extract_domains(message)
        self.capabilities = extract_capabilities(message)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def _is_list_of_str(v) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def validate_message_shape(m) -> str | None:
    """Return a description of the first structural problem, or None if OK."""
    if not isinstance(m, dict):
        return "message must be an object"
    for key in ("message_id", "message_type"):
        if not isinstance(m.get(key), str) or not ascii_strip(m[key]):
            return f"{key} must be a non-empty string"

    def opt_dict(parent: dict, key: str, path: str):
        v = parent.get(key)
        if v is not None and not isinstance(v, dict):
            return f"{path} must be an object"
        return None

    sender = m.get("sender")
    if not isinstance(sender, dict):
        return "sender must be an object"
    if not isinstance(sender.get("agent_id"), str) or not ascii_strip(sender["agent_id"]):
        return "sender.agent_id must be a non-empty string"
    if sender.get("capabilities") is not None and not _is_list_of_str(sender["capabilities"]):
        return "sender.capabilities must be a list of strings"
    err = opt_dict(m, "receiver", "receiver")
    if err:
        return err
    receiver = m.get("receiver") or {}
    if receiver.get("agent_id") is not None and not isinstance(receiver["agent_id"], str):
        return "receiver.agent_id must be a string"
    for key in ("payload", "metadata"):
        err = opt_dict(m, key, key)
        if err:
            return err
    meta = m.get("metadata") or {}
    for key in ("tags", "domains"):
        if meta.get(key) is not None and not _is_list_of_str(meta[key]):
            return f"metadata.{key} must be a list of strings"
    if meta.get("domain") is not None and not isinstance(meta["domain"], str):
        return "metadata.domain must be a string"
    err = opt_dict(meta, "ethics", "metadata.ethics")
    if err:
        return err
    ethics = meta.get("ethics") or {}
    if ethics.get("risk_tier") is not None and not isinstance(ethics["risk_tier"], str):
        return "metadata.ethics.risk_tier must be a string"
    if ethics.get("consent_tokens") is not None and not isinstance(ethics["consent_tokens"], list):
        return "metadata.ethics.consent_tokens must be a list"
    for key in ("human_approval", "synthetic_content"):
        err = opt_dict(ethics, key, f"metadata.ethics.{key}")
        if err:
            return err
    payload = m.get("payload") or {}
    if payload.get("knowledge_type") is not None and not isinstance(payload["knowledge_type"], str):
        return "payload.knowledge_type must be a string"
    if payload.get("domain") is not None and not isinstance(payload["domain"], str):
        return "payload.domain must be a string"
    for key in ("domains", "tags", "capabilities"):
        if payload.get(key) is not None and not _is_list_of_str(payload[key]):
            return f"payload.{key} must be a list of strings"
    err = opt_dict(payload, "constraints", "payload.constraints")
    if err:
        return err
    constraints = payload.get("constraints") or {}
    if constraints.get("required_capabilities") is not None \
            and not _is_list_of_str(constraints["required_capabilities"]):
        return "payload.constraints.required_capabilities must be a list of strings"
    if constraints.get("domains") is not None and not _is_list_of_str(constraints["domains"]):
        return "payload.constraints.domains must be a list of strings"
    err = opt_dict(constraints, "ethics", "payload.constraints.ethics")
    if err:
        return err
    return None


def _safe_id(message, *path) -> str:
    cur = message
    for p in path:
        if not isinstance(cur, dict):
            return ""
        cur = cur.get(p)
    return cur if isinstance(cur, str) else ""


async def _maybe_await(v):
    return await v if inspect.isawaitable(v) else v


class EVL:
    """
    Ethics Validation Layer — 6-step pipeline.

    Usage:
        evl = EVL(pur=pur, eal=eal, consent_mgr=consent_mgr,
                  cascade_breaker=cascade, risk_classifier=risk_cls,
                  mode=EVLMode.standard(), approval_verifier=verify_fn)
        result = await evl.validate(message)

    ``pur``, ``eal`` and ``consent_mgr`` are mandatory (ValueError otherwise).
    ``mode``: EVLMode, a mode name ("minimal"/"standard"/"full") or None (= full;
        the cascade step is then active only if a breaker is supplied). An explicit
        mode that enables cascade_check requires ``cascade_breaker``.
    ``approval_verifier``: fn(signing_bytes, signature, approver_id) -> bool (sync or
        async) used by the autonomy gate. It MUST check that ``approver_id`` owns the
        key that made ``signature``. Without one, human approvals are rejected
        (fail closed) unless ``insecure_allow_unsigned_approval=True`` (tests only).
        Approvals are single-use: a bounded replay cache keyed on the lowercase hex
        SHA3-256 of the approval signing bytes (NOT the signature string, whose
        encoding a verifier may accept in several forms) rejects a second
        presentation until the approval expires
        (see specs/CANONICAL.md "Human approval binding").
    ``approval_max_age_seconds``: finite number >= 0 (ValueError otherwise).
    ``consent_subject`` (metadata.ethics) is supplied by the sender: it is only as
        trustworthy as the signed consent token it must match; it is not itself
        an authenticated identity.
    """

    def __init__(self, pur=None, eal=None, consent_mgr=None,
                 cascade_breaker=None, risk_classifier=None,
                 bias_validator=None, synthetic_labeler=None,
                 strict_bias: bool = False, mode=None, plugins=None,
                 approval_verifier=None,
                 insecure_allow_unsigned_approval: bool = False,
                 approval_max_age_seconds: float = DEFAULT_APPROVAL_MAX_AGE_SECONDS,
                 approval_replay_cache_size: int = DEFAULT_APPROVAL_REPLAY_CACHE_SIZE):
        missing = [n for n, v in (("pur", pur), ("consent_mgr", consent_mgr), ("eal", eal))
                   if v is None]
        if missing:
            raise ValueError(f"EVL requires mandatory components: {', '.join(missing)}")
        self.pur = pur
        self.eal = eal
        self.consent_mgr = consent_mgr
        self.cascade_breaker = cascade_breaker
        self.risk_classifier = risk_classifier
        self.bias_validator = bias_validator
        self.synthetic_labeler = synthetic_labeler
        self.strict_bias = strict_bias  # reject vs warn on missing bias_disclosure
        self.plugins = plugins
        self.approval_verifier = approval_verifier
        self.insecure_allow_unsigned_approval = insecure_allow_unsigned_approval
        if (isinstance(approval_max_age_seconds, bool)
                or not isinstance(approval_max_age_seconds, (int, float))
                or not math.isfinite(approval_max_age_seconds)
                or approval_max_age_seconds < 0):
            raise ValueError("approval_max_age_seconds must be a finite number >= 0")
        self.approval_max_age_seconds = approval_max_age_seconds
        self.approval_replay_cache_size = approval_replay_cache_size
        self._approval_seen: dict[str, datetime] = {}   # replay key (sha3-256 hex of signing bytes) -> expiry
        self._approval_lock = threading.Lock()
        if mode is None:
            self.mode = EVLMode.full()
        else:
            self.mode = EVLMode.from_name(mode)
            if self.mode.is_step_enabled("cascade_check") and cascade_breaker is None:
                raise ValueError("mode enables cascade_check but no cascade_breaker was supplied")
        if getattr(consent_mgr, "is_operational", True) is False:
            logger.warning("consent manager has no verifier; regulated-domain "
                           "messages will be rejected")

    # ------------------------------------------------------------------ API
    async def validate(self, message: dict) -> EVLResult:
        """
        Run the EVL pipeline on a message. Always returns an EVLResult and logs
        the decision to the EAL. Never raises for bad input or internal errors
        (those become REJECT results).
        """
        run = _Run()
        try:
            return await self._validate(message, run)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("EVL internal error; rejecting message")
            result = EVLResult(
                status="REJECT", checks_performed=list(run.checks),
                code=EVLCode.EVL_015, reason="Internal validation error",
                remediation="Retry later or contact the node operator",
                warnings=list(run.warnings))
            try:
                await self._log_to_eal(message, result)
            except Exception:
                logger.exception("failed to write EAL entry for internal-error rejection")
            return result

    @staticmethod
    def task_hash(message: dict) -> str:
        """Canonical task hash a human approval binds to:
        ``SHA3-256(utf8(canonical_json({"message_type": ..., "payload": ...})))``
        (lowercase hex; canonical JSON as in specs/CANONICAL.md section 1, so
        floats in the payload are not representable and raise ValueError)."""
        from ocp.ethics.eal import canonical_hash
        return canonical_hash({"message_type": message.get("message_type"),
                               "payload": message.get("payload") or {}})

    @staticmethod
    def approval_signing_bytes(approval: dict) -> bytes:
        """Bytes a human approval signature must cover:
        ``utf8(canonical_json({"approved_at", "approver_id", "message_id", "task_hash"}))``
        (keys sorted, no whitespace). All four members are required strings.
        ``method``/``scope``/``signature`` are NOT part of the signed bytes."""
        from ocp.ethics.eal import canonical_json
        d = {}
        for k in APPROVAL_SIGNED_FIELDS:
            v = approval.get(k) if isinstance(approval, dict) else None
            if not isinstance(v, str) or not v:
                raise ValueError(f"human_approval.{k} is required to compute signing bytes")
            d[k] = v
        return canonical_json(d).encode("utf-8")

    @classmethod
    def approval_replay_key(cls, approval: dict) -> str:
        """Replay-cache key: lowercase hex SHA3-256 of the approval signing bytes."""
        return hashlib.sha3_256(cls.approval_signing_bytes(approval)).hexdigest()

    def _approval_replayed(self, signature: str, now: datetime) -> bool:
        with self._approval_lock:
            for k in [k for k, exp in self._approval_seen.items() if exp <= now]:
                del self._approval_seen[k]
            return signature in self._approval_seen

    def _approval_consume(self, signature: str, now: datetime) -> str | None:
        """Atomically record the signature. Returns an error string or None."""
        with self._approval_lock:
            if signature in self._approval_seen:
                return "human_approval already used (replay)"
            if len(self._approval_seen) >= self.approval_replay_cache_size:
                return "human_approval replay cache full; cannot accept new approvals"
            ttl = self.approval_max_age_seconds + APPROVAL_CLOCK_SKEW_SECONDS
            self._approval_seen[signature] = now + timedelta(seconds=ttl)
            return None

    # ------------------------------------------------------------- pipeline
    def _effective_mode(self, ctx: _Ctx) -> EVLMode:
        mode = self.mode
        declared = ctx.ethics.get("risk_tier")
        if declared is not None:
            mode = mode.merged_with(EVLMode.from_risk_tier(declared))
        return mode

    def _risk_tier(self, ctx: _Ctx) -> str:
        declared = ctx.ethics.get("risk_tier")
        tier = normalize_tag(declared) if declared is not None else RiskTier.LIMITED.value
        if tier not in _TIER_RANK:
            tier = RiskTier.HIGH.value  # unknown -> strict
        if self.risk_classifier is not None:
            try:
                classified = self.risk_classifier.classify(sorted(ctx.domains), ctx.capabilities)
                c = normalize_tag(getattr(classified, "value", str(classified)))
                if c not in _TIER_RANK:
                    c = RiskTier.HIGH.value  # unknown classifier output -> strict
                if _TIER_RANK[c] > _TIER_RANK[tier]:
                    tier = c
            except Exception:
                logger.exception("risk classifier failed; assuming high")
                tier = RiskTier.HIGH.value
        return tier

    async def _validate(self, message: dict, run: _Run) -> EVLResult:
        problem = validate_message_shape(message)
        if problem:
            result = EVLResult(
                status="REJECT", checks_performed=[], code=EVLCode.EVL_014,
                reason=f"Malformed message: {problem}",
                remediation="Fix the message structure and resubmit")
            await self._log_to_eal(message, result)
            return result

        ctx = _Ctx(message)
        mode = self._effective_mode(ctx)
        ctx.risk_tier = self._risk_tier(ctx)

        steps = [
            ("prohibited_use_scan", self._step1_prohibited_use),
            ("consent_verification", self._step2_consent),
            ("autonomy_gate", self._step3_autonomy),
            ("bias_check", self._step4_bias),
            ("synthetic_content_check", self._step5_synthetic),
            ("cascade_check", self._step6_cascade),
        ]
        for name, fn in steps:
            active = mode.is_step_enabled(name)
            if name == "cascade_check" and self.cascade_breaker is None:
                active = False
            if active:
                check = await fn(ctx)
                run.checks.append(name)  # recorded only after the step ran
                run.warnings.extend(check.warnings)
                if check.is_warning and check.reason:
                    run.warnings.append(check.reason)
                if not check.passed and not check.is_warning:
                    return await self._reject(message, run, check.code, check.reason,
                                              check.remediation)
            rejected = await self._run_plugins(ctx, run, name)
            if rejected:
                return rejected

        # plugins attached to unknown step names run last
        rejected = await self._run_plugins(ctx, run, None)
        if rejected:
            return rejected

        result = EVLResult(status="PASS", checks_performed=list(run.checks),
                           warnings=list(run.warnings))
        await self._log_to_eal(message, result)
        return result

    async def _reject(self, message, run: _Run, code, reason, remediation) -> EVLResult:
        result = EVLResult(status="REJECT", checks_performed=list(run.checks),
                           code=code, reason=reason, remediation=remediation,
                           warnings=list(run.warnings))
        await self._log_to_eal(message, result)
        return result

    async def _run_plugins(self, ctx: _Ctx, run: _Run, step):
        reg = self.plugins
        if reg is None:
            return None
        if step is None:
            hook = [p for p in reg._plugins.values() if p.after not in STEP_NAMES]
            if not hook:
                return None
            # run on the real registry (require_all, breaker, executor apply)
            results = await reg.run_plugins(ctx.message, self._plugin_context(run),
                                            plugins=hook)
        else:
            if not reg.plugins_after(step):
                return None
            results = await reg.run_plugins(ctx.message, self._plugin_context(run), after=step)
        for r in results:
            run.checks.append(f"plugin:{r.plugin}")
            if r.passed:
                continue
            if r.is_warning or (r.errored and not r.required):
                if r.reason:
                    run.warnings.append(r.reason)
                continue
            if r.errored:
                code = EVLCode.EVL_015
            else:
                try:
                    code = EVLCode(r.code) if r.code else EVLCode.EVL_015
                except ValueError:
                    code = EVLCode.EVL_015
            return await self._reject(ctx.message, run, code,
                                      r.reason or f"Plugin {r.plugin} rejected the message",
                                      r.remediation)
        return None

    @staticmethod
    def _plugin_context(run: _Run) -> dict:
        return {"checks_performed": list(run.checks), "warnings": list(run.warnings)}

    # ---------------------------------------------------------------- steps
    def _consent_validator(self, ctx: _Ctx):
        subject = ctx.ethics.get("consent_subject")
        subject = subject if isinstance(subject, str) and subject else None
        audience = ctx.receiver or None  # None => any audience-bound token fails

        async def validator(tokens, domain):
            return await self.consent_mgr.validate_for_domain(
                tokens, domain, subject=subject, audience=audience)
        return validator

    async def _step1_prohibited_use(self, ctx: _Ctx) -> EVLCheck:
        """Step 1: Match against Prohibited Use Registry (all matches considered)."""
        matches = await self.pur.scan(ctx.message, consent_validator=self._consent_validator(ctx))
        if isinstance(matches, list):
            matches = list(matches)
        else:
            matches = [matches] if matches else []
        blocking = [m for m in matches if getattr(m, "severity", "block") != "warn"]
        warns = [f"PUR advisory {m.pur_id}: {m.description}" for m in matches
                 if getattr(m, "severity", "block") == "warn"]
        if blocking:
            first = blocking[0]
            reason = first.description
            if len(blocking) > 1:
                reason += " (also: " + "; ".join(
                    f"{m.pur_id} {m.category}" for m in blocking[1:]) + ")"
            return EVLCheck(name="prohibited_use_scan", passed=False,
                            code=first.evl_code, reason=reason,
                            remediation=first.remediation, warnings=warns)
        return EVLCheck(name="prohibited_use_scan", passed=True, warnings=warns)

    async def _step2_consent(self, ctx: _Ctx) -> EVLCheck:
        """Step 2: Validate consent tokens for regulated domains (dot-boundary prefix)."""
        regulated = regulated_domains_in(ctx.domains)
        if not regulated:
            return EVLCheck(name="consent_verification", passed=True)

        tokens = ctx.ethics.get("consent_tokens")
        if not isinstance(tokens, list) or not tokens:
            return EVLCheck(
                name="consent_verification", passed=False,
                code=EVLCode.EVL_007,
                reason=f"Missing consent token for regulated domains: {sorted(regulated)}",
                remediation="Attach valid consent token with matching scope"
            )

        validator = self._consent_validator(ctx)
        for domain in sorted(regulated):
            if not await validator(tokens, domain):
                return EVLCheck(
                    name="consent_verification", passed=False,
                    code=EVLCode.EVL_007,
                    reason=f"No valid consent token covers domain: {domain}",
                    remediation=f"Attach consent token with scope covering {domain}"
                )
        return EVLCheck(name="consent_verification", passed=True)

    async def _step3_autonomy(self, ctx: _Ctx) -> EVLCheck:
        """Step 3: HITL gate for task requests touching physical-actuator domains.

        The gate is derived from the message's domains/capabilities, NOT from a
        sender-supplied flag: a task_request in a physical domain always needs a
        verified, fresh, message-bound human approval.
        """
        constraints = ctx.payload.get("constraints") or {}
        task_ethics = constraints.get("ethics") or {}
        autonomous_flag = bool(task_ethics.get("autonomous_execution", False))
        # Fail closed on the message type: only known non-actuating types skip the gate, so an unknown type or
        # a different spelling of task_request ("Task_Request", "task_request ") cannot bypass it.
        if not is_actuating_message_type(ctx.msg_type) and not autonomous_flag:
            return EVLCheck(name="autonomy_gate", passed=True)

        needs_hitl = physical_domains_in(ctx.domains)
        if not needs_hitl:
            return EVLCheck(name="autonomy_gate", passed=True)

        def deny(reason, remediation="Add a valid human_approval record with MFA signature"):
            return EVLCheck(name="autonomy_gate", passed=False, code=EVLCode.EVL_008,
                            reason=reason, remediation=remediation)

        approval = ctx.ethics.get("human_approval")
        if not approval:
            return deny(f"Task in physical domain {sorted(needs_hitl)} requires human approval")
        missing = [f for f in REQUIRED_APPROVAL_FIELDS
                   if not isinstance(approval.get(f), str) or not ascii_strip(approval[f])]
        if missing:
            return deny("human_approval record incomplete",
                        f"Required non-empty fields: {list(REQUIRED_APPROVAL_FIELDS)}")
        if approval["approver_id"] == ctx.sender:
            return deny("human_approval approver must differ from the requesting agent")

        # binding to this message AND task content (both required)
        if not isinstance(approval.get("message_id"), str) or not approval["message_id"] \
                or not isinstance(approval.get("task_hash"), str) or not approval["task_hash"]:
            return deny("human_approval must carry both message_id and task_hash")
        if approval["message_id"] != ctx.msg_id:
            return deny("human_approval is bound to a different message")
        try:
            expected_hash = self.task_hash(ctx.message)
        except ValueError:
            return deny("task payload cannot be canonically hashed for approval binding",
                        "Encode numbers as integers or strings so the task can be bound")
        if approval["task_hash"] != expected_hash:
            return deny("human_approval is bound to a different task")

        # freshness
        approved_at = parse_timestamp(approval["approved_at"])
        if approved_at is None:
            return deny("human_approval.approved_at is not a valid timestamp")
        now = datetime.now(timezone.utc)
        age = (now - approved_at).total_seconds()
        if age > self.approval_max_age_seconds:
            return deny("human_approval has expired")
        if age < -APPROVAL_CLOCK_SKEW_SECONDS:
            return deny("human_approval.approved_at is in the future")
        try:
            replay_key = self.approval_replay_key(approval)
        except ValueError:
            return deny("human_approval record incomplete")
        if self._approval_replayed(replay_key, now):
            return deny("human_approval already used (replay)")

        # signature
        if self.approval_verifier is not None:
            try:
                ok = bool(await _maybe_await(self.approval_verifier(
                    self.approval_signing_bytes(approval), approval["signature"],
                    approval["approver_id"])))
            except Exception:
                logger.exception("approval verifier error")
                ok = False
            if not ok:
                return deny("human_approval signature invalid")
        elif not self.insecure_allow_unsigned_approval:
            return deny("no approval verifier configured; cannot verify human_approval",
                        "Configure EVL(approval_verifier=...)")
        err = self._approval_consume(replay_key, now)
        if err:
            return deny(err, "Obtain a fresh human approval for this message")
        return EVLCheck(name="autonomy_gate", passed=True)

    async def _step4_bias(self, ctx: _Ctx) -> EVLCheck:
        """Step 4: Bias disclosure check (advisory or strict)."""
        knowledge_type = ctx.payload.get("knowledge_type")
        if knowledge_type not in ("insight", "embedding", "model_delta"):
            return EVLCheck(name="bias_check", passed=True)

        is_high_risk = ctx.risk_tier in (RiskTier.HIGH.value, RiskTier.UNACCEPTABLE.value)
        disclosure = ctx.ethics.get("bias_disclosure")
        has_disclosure = isinstance(disclosure, dict) and bool(disclosure)

        if not has_disclosure and is_high_risk:
            if self.strict_bias:
                return EVLCheck(
                    name="bias_check", passed=False,
                    code=EVLCode.EVL_013,
                    reason="Missing bias_disclosure on high-risk knowledge payload",
                    remediation="Add bias_disclosure with known_biases, mitigation, residual_risk"
                )
            return EVLCheck(
                name="bias_check", passed=True, is_warning=True,
                reason="Advisory: bias_disclosure missing on high-risk payload"
            )
        return EVLCheck(name="bias_check", passed=True)

    async def _step5_synthetic(self, ctx: _Ctx) -> EVLCheck:
        """Step 5: Verify synthetic content labeling."""
        payload, ethics = ctx.payload, ctx.ethics
        is_synthetic = payload.get("is_synthetic", False) is True
        knowledge_type = payload.get("knowledge_type")

        if not is_synthetic and knowledge_type not in ("generated_text", "generated_image",
                                                         "generated_audio", "generated_video"):
            return EVLCheck(name="synthetic_content_check", passed=True)

        synthetic_label = ethics.get("synthetic_content")
        if not synthetic_label:
            return EVLCheck(
                name="synthetic_content_check", passed=False,
                code=EVLCode.EVL_011,
                reason="Synthetic content detected without synthetic_content label",
                remediation="Add synthetic_content metadata with generation_method and generating_agent"
            )

        required = {"is_synthetic", "generation_method", "generating_agent", "generated_at"}
        if not required.issubset(synthetic_label.keys()):
            return EVLCheck(
                name="synthetic_content_check", passed=False,
                code=EVLCode.EVL_011,
                reason=f"Incomplete synthetic_content label, missing: {sorted(required - synthetic_label.keys())}",
                remediation="Complete all required fields"
            )
        if synthetic_label.get("is_synthetic") is not True:
            return EVLCheck(
                name="synthetic_content_check", passed=False,
                code=EVLCode.EVL_011,
                reason="synthetic_content label does not declare is_synthetic=true",
                remediation="Label generated content as synthetic"
            )
        return EVLCheck(name="synthetic_content_check", passed=True)

    async def _step6_cascade(self, ctx: _Ctx) -> EVLCheck:
        """Step 6: record this propagation, then check the cascade circuit breaker."""
        # Key on a hash of the message CONTENT (type + payload), not on the sender-chosen message_id, which
        # is trivially varied to evade the breaker. Breakers that do not accept a content hash fall back
        # to the message_id.
        content_hash = self._content_key(ctx.message)
        if ctx.msg_id and ctx.sender:
            self._breaker_call(self.cascade_breaker.record_propagation, ctx.msg_id, ctx.sender, content_hash)
        is_triggered = await _maybe_await(self._breaker_call(self.cascade_breaker.check, ctx.msg_id, content_hash))
        if is_triggered:
            return EVLCheck(
                name="cascade_check", passed=False,
                code=EVLCode.EVL_012,
                reason=f"Cascade circuit breaker triggered for {ctx.msg_id}",
                remediation="Wait for cascade pause period or originator confirmation"
            )
        return EVLCheck(name="cascade_check", passed=True)

    @classmethod
    def _content_key(cls, message: dict) -> str:
        """Stable key for what the message says, independent of its id: sha256 of the canonical task bytes."""
        try:
            return "sha256:" + cls.task_hash(message)
        except ValueError:  # floats are not canonical-JSON representable: hash a deterministic rendering
            import json
            body = json.dumps({"message_type": message.get("message_type"), "payload": message.get("payload") or {}},
                              sort_keys=True, separators=(",", ":"), default=str)
            return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()

    @staticmethod
    def _breaker_call(fn, message_id, *rest):
        """Call a breaker method with a content hash if it accepts one, else with the message id only."""
        try:
            params = inspect.signature(fn).parameters
        except (TypeError, ValueError):
            params = {}
        if "content_hash" in params:
            return fn(message_id, *rest[:-1], content_hash=rest[-1])
        return fn(message_id, *rest[:-1])

    async def _log_to_eal(self, message, result: EVLResult):
        """Log EVL decision to Ethics Audit Log."""
        await self.eal.log(
            message_id=_safe_id(message, "message_id"),
            message_type=_safe_id(message, "message_type"),
            sender=_safe_id(message, "sender", "agent_id"),
            receiver=_safe_id(message, "receiver", "agent_id"),
            evl_result=result
        )
