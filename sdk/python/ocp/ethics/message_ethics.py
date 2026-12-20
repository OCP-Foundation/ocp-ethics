"""
OCPUMF Ethics Metadata Builder and Validator.
Ref: Integration Spec INT-001, INT-002, INT-003, INT-004

Builds and validates the metadata.ethics object for OCP messages.
"""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any
from ocp.ethics.constants import RiskTier, EVLCode, ascii_strip, utc_now_timestamp


# All valid message types including ethics additions
ETHICS_MESSAGE_TYPES = frozenset([
    "ethics_report", "ethics_appeal", "pur_update",
    "decommission_notice", "sanctions_screen", "cascade_alert",
])

# All valid EVL error codes
EVL_ERROR_CODES = frozenset([c.value for c in EVLCode])


class EthicsMetadataBuilder:
    """
    Builds the metadata.ethics object for OCPUMF messages.

    Usage:
        builder = EthicsMetadataBuilder()
        ethics = builder.build(
            risk_tier="high",
            consent_tokens=[token.to_dict()],
            bias_disclosure=disclosure.to_dict(),
        )
        message["metadata"]["ethics"] = ethics
    """

    def build(self, risk_tier: str = None,
              consent_tokens: list[dict] = None,
              bias_disclosure: dict = None,
              human_approval: dict = None,
              compute_footprint: dict = None,
              synthetic_content: dict = None,
              dual_use_assessment: str = None,
              psychological_profile_consent: dict = None,
              cognitive_data_classification: bool = None,
              evl_result: dict = None) -> dict:
        """Build a complete metadata.ethics object."""
        ethics = {}

        if risk_tier:
            ethics["risk_tier"] = risk_tier
        if consent_tokens:
            ethics["consent_tokens"] = consent_tokens
        if bias_disclosure:
            ethics["bias_disclosure"] = bias_disclosure
        if human_approval:
            ethics["human_approval"] = human_approval
        if compute_footprint:
            ethics["compute_footprint"] = compute_footprint
        if synthetic_content:
            ethics["synthetic_content"] = synthetic_content
        if dual_use_assessment:
            ethics["dual_use_assessment"] = dual_use_assessment
        if psychological_profile_consent is not None:
            ethics["psychological_profile_consent"] = psychological_profile_consent
        if cognitive_data_classification is not None:
            ethics["cognitive_data_classification"] = cognitive_data_classification
        if evl_result:
            ethics["evl_result"] = evl_result

        return ethics

    def build_human_approval(self, approver_id: str, method: str,
                             scope: str, signature: str,
                             approved_at: str = None,
                             message_id: str = None,
                             task_hash: str = None) -> dict:
        """Build a human_approval record.

        EVL requires ``message_id`` and ``task_hash`` (the signature must cover
        them, see ``EVL.approval_signing_bytes``); they are omitted from the
        record when not given, which EVL will reject. ``approved_at`` defaults to
        the canonical ms-Z timestamp.
        """
        rec = {
            "approver_id": approver_id,
            "approved_at": approved_at or utc_now_timestamp(),
            "method": method,
            "scope": scope,
            "signature": signature,
        }
        if message_id is not None:
            rec["message_id"] = message_id
        if task_hash is not None:
            rec["task_hash"] = task_hash
        return rec

    def build_compute_footprint(self, flops: float = None, energy_kwh: float = None,
                                 carbon_gco2e: float = None, region: str = None) -> dict:
        """Build a compute_footprint record."""
        fp = {}
        if flops is not None: fp["flops_estimated"] = flops
        if energy_kwh is not None: fp["energy_kwh"] = energy_kwh
        if carbon_gco2e is not None: fp["carbon_gco2e"] = carbon_gco2e
        if region: fp["datacenter_region"] = region
        return fp


_CONSENT_BASES = frozenset([
    "irb_approval", "patient_consent", "parental_consent", "regulatory_mandate",
    "legitimate_interest", "public_interest", "indigenous_consent",
    "explicit_individual_consent", "explicit_cognitive_consent",
])


def _ts(value):
    """Parse an ISO-8601 date-time; None if invalid/not a string."""
    if not isinstance(value, str) or not ascii_strip(value):
        return None
    try:
        dt = datetime.fromisoformat(ascii_strip(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _nonempty_str(v) -> bool:
    return isinstance(v, str) and bool(ascii_strip(v))


class EthicsMetadataValidator:
    """Validates metadata.ethics objects against the schema.

    Type-safe: malformed input is REPORTED in the issues list, never raised.
    Booleans must be real booleans (the string "false" is not False).
    """

    REQUIRED_FIELDS_ETHICAL = {"risk_tier", "evl_result"}

    def _validate_consent_token(self, token, idx, issues, now):
        p = f"consent_tokens[{idx}]"
        if not isinstance(token, dict):
            issues.append(f"{p} must be an object")
            return
        tid = token.get("token_id")
        if not _nonempty_str(tid):
            issues.append("Consent token missing token_id")
        elif not tid.startswith("ct-"):
            issues.append(f"{p}.token_id must start with 'ct-'")
        if not _nonempty_str(token.get("signature")):
            issues.append("Consent token missing signature")
        if not _nonempty_str(token.get("scope")):
            issues.append("Consent token missing scope")
        basis = token.get("basis")
        if basis is not None and basis not in _CONSENT_BASES:
            issues.append(f"{p}.basis invalid: {basis!r}")
        issuer = token.get("issuer")
        if issuer is not None and not (isinstance(issuer, str) and issuer.startswith("did:ocp:")):
            issues.append(f"{p}.issuer must match ^did:ocp:")
        issued = _ts(token.get("issued_at")) if "issued_at" in token else None
        expires = _ts(token.get("expires_at")) if "expires_at" in token else None
        if "issued_at" in token and issued is None:
            issues.append(f"{p}.issued_at is not a valid date-time")
        if "expires_at" in token:
            if expires is None:
                issues.append(f"{p}.expires_at is not a valid date-time")
            elif expires < now:
                issues.append(f"{p} has expired")
            elif issued is not None and expires <= issued:
                issues.append(f"{p}.expires_at must be after issued_at")

    def validate(self, ethics: dict, conformance_level: str = "ocp_core") -> tuple[bool, list[str]]:
        """Validate ethics metadata. Returns (is_valid, issues)."""
        if not isinstance(ethics, dict):
            return False, ["ethics metadata must be an object"]
        issues = []
        now = datetime.now(timezone.utc)

        if conformance_level == "ocp_ethical":
            for field in sorted(self.REQUIRED_FIELDS_ETHICAL):
                if field not in ethics:
                    issues.append(f"Missing required field for OCP Ethical: {field}")

        # Validate risk_tier
        if "risk_tier" in ethics:
            valid_tiers = {t.value for t in RiskTier}
            rt = ethics["risk_tier"]
            if not isinstance(rt, str) or rt not in valid_tiers:
                issues.append(f"Invalid risk_tier: {rt!r}")

        # Validate consent tokens
        tokens = ethics.get("consent_tokens", [])
        if tokens is None:
            tokens = []
        if not isinstance(tokens, list):
            issues.append("consent_tokens must be an array")
        else:
            for i, token in enumerate(tokens):
                self._validate_consent_token(token, i, issues, now)

        # Validate bias_disclosure
        bd = ethics.get("bias_disclosure")
        if bd is not None:
            if not isinstance(bd, dict):
                issues.append("bias_disclosure must be an object")
            elif "residual_risk" in bd and bd["residual_risk"] not in ("low", "medium", "high"):
                issues.append(f"Invalid bias_disclosure.residual_risk: {bd['residual_risk']!r}")

        # Validate human_approval
        ha = ethics.get("human_approval")
        if ha is not None:
            if not isinstance(ha, dict):
                issues.append("human_approval must be an object or null")
            else:
                required = {"approver_id", "approved_at", "method", "signature"}
                missing = required - ha.keys()
                if missing:
                    issues.append(f"human_approval missing fields: {sorted(missing)}")
                for f in sorted(required & ha.keys()):
                    if not _nonempty_str(ha[f]):
                        issues.append(f"human_approval.{f} must be a non-empty string")
                if "approved_at" in ha and _nonempty_str(ha["approved_at"]) and _ts(ha["approved_at"]) is None:
                    issues.append("human_approval.approved_at is not a valid date-time")

        # Validate synthetic_content
        sc = ethics.get("synthetic_content")
        if sc is not None:
            if not isinstance(sc, dict):
                issues.append("synthetic_content must be an object or null")
            else:
                required = {"is_synthetic", "generation_method", "generating_agent", "generated_at"}
                missing = required - sc.keys()
                if missing:
                    issues.append(f"synthetic_content missing fields: {sorted(missing)}")
                if "is_synthetic" in sc and not isinstance(sc["is_synthetic"], bool):
                    issues.append("synthetic_content.is_synthetic must be a boolean")
                ga = sc.get("generating_agent")
                if "generating_agent" in sc and not (isinstance(ga, str) and ga.startswith("did:ocp:")):
                    issues.append("synthetic_content.generating_agent must match ^did:ocp:")
                if "generated_at" in sc and _ts(sc["generated_at"]) is None:
                    issues.append("synthetic_content.generated_at is not a valid date-time")

        # Validate compute_footprint
        cf = ethics.get("compute_footprint")
        if cf is not None:
            if not isinstance(cf, dict):
                issues.append("compute_footprint must be an object or null")
            else:
                for f in ("flops_estimated", "energy_kwh", "carbon_gco2e"):
                    v = cf.get(f)
                    if f in cf and (isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or v < 0):
                        issues.append(f"compute_footprint.{f} must be a non-negative number")

        # Validate evl_result
        er = ethics.get("evl_result")
        if er is not None:
            if not isinstance(er, dict):
                issues.append("evl_result must be an object")
            else:
                if er.get("status") not in ("PASS", "REJECT"):
                    issues.append(f"evl_result.status invalid: {er.get('status')!r}")
                if not isinstance(er.get("checks_performed"), list):
                    issues.append("evl_result.checks_performed must be an array")
                if _ts(er.get("timestamp")) is None:
                    issues.append("evl_result.timestamp must be a valid date-time")

        # Validate flags
        cdc = ethics.get("cognitive_data_classification")
        if cdc is not None and not isinstance(cdc, bool):
            issues.append("cognitive_data_classification must be a boolean or null")
        pc = ethics.get("psychological_profile_consent")
        if pc is not None and not isinstance(pc, dict):
            issues.append("psychological_profile_consent must be an object or null")

        # Validate dual_use_assessment
        dua = ethics.get("dual_use_assessment")
        if dua is not None and (not isinstance(dua, str) or dua not in (
                "no_dual_use_concern", "dual_use_aware", "dual_use_restricted")):
            issues.append(f"Invalid dual_use_assessment: {dua!r}")

        return len(issues) == 0, issues
