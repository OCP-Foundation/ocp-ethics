#!/usr/bin/env python3
"""Regenerate ``python_interop.json`` from the Python reference SDK.

The TypeScript tests replay this file to prove the TypeScript SDK agrees with the
Python reference byte for byte (consent signing bytes, PUR signing bytes, human
approval signing bytes and task hash, PKCE, selective-disclosure proofs).

Usage (from the repository root):

    python sdk/typescript/test/fixtures/generate_python_interop.py          # rewrite the file
    python sdk/typescript/test/fixtures/generate_python_interop.py --check  # exit 1 if stale

The output is deterministic: the only random input in the reference code (the
selective-disclosure salts) is replaced by a fixed, reproducible byte stream.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
OUT = HERE / "python_interop.json"
sys.path.insert(0, str(HERE.parents[2] / "python"))  # sdk/python

from ocp.ethics.consent import ConsentToken  # noqa: E402
from ocp.ethics.constants import EVLCode  # noqa: E402
from ocp.ethics.evl import EVL  # noqa: E402
from ocp.ethics.oauth import PKCEChallenge  # noqa: E402
from ocp.ethics.pur import ProhibitedUsePattern  # noqa: E402
from ocp.ethics.selective_disclosure import DisclosurePolicy, SelectiveDisclosureEngine  # noqa: E402


def _fixed_urandom():
    """Deterministic stand-in for os.urandom (reproducible salts)."""
    counter = {"n": 0}

    def urandom(n: int) -> bytes:
        counter["n"] += 1
        return hashlib.sha256(b"ocp-interop-salt:%d" % counter["n"]).digest()[:n]

    return urandom


def build() -> dict:
    # --- consent token -------------------------------------------------------------
    token = ConsentToken(
        token_id="ct-1", scope="healthcare", basis="irb_approval", reference="IRB-é1",
        issued_at="2026-11-05T12:00:00.000Z", expires_at="2027-11-05T12:00:00Z",
        issuer="did:ocp:testnet:eab", revocable=True, signature="sig",
        subject_count=5, k_value=60, subject="subj-1", audience="did:ocp:testnet:b",
    )

    # --- prohibited-use pattern (TypeScript entry shape is camelCase) --------------
    pattern = {"type": "lethal_capability_check", "capabilities": ["cap:custom:*:x"]}
    pur = ProhibitedUsePattern(
        pur_id="pur-100", version=2, category="x", evl_code=EVLCode("EVL-002"),
        description="d é", pattern=pattern, severity="warn", remediation="r",
        issued_by="did:ocp:testnet:eab", signature="s",
    )
    pur_entry = {
        "purId": "pur-100", "version": 2, "category": "x", "evlCode": "EVL-002",
        "description": "d é", "pattern": pattern, "severity": "warn",
        "remediation": "r", "issuedBy": "did:ocp:testnet:eab", "signature": "s",
    }

    # --- human approval + task hash ------------------------------------------------
    task_message = {
        "message_type": "task_request",
        "payload": {"a": [1, 2, {"b": "é\U0001F600"}], "z": None, "t": True},
    }
    task_hash = EVL.task_hash(task_message)
    approval = {
        "approver_id": "human-1", "approved_at": "2026-11-05T12:00:00.000Z", "method": "mfa",
        "message_id": "m1", "task_hash": task_hash, "signature": "zz",
    }

    # --- PKCE (RFC 7636 appendix B) ------------------------------------------------
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

    # --- selective disclosure ------------------------------------------------------
    knowledge = {
        "conclusions": "ok é", "confidence": 3, "extra": {"b": 1, "a": [None, True]},
        "k5": "x", "methodology": "m", "raw_data": "r", "\U0001F600": 1,
    }
    with mock.patch("os.urandom", _fixed_urandom()):
        partial = SelectiveDisclosureEngine().disclose(knowledge, DisclosurePolicy(name="custom"))
    assert SelectiveDisclosureEngine().verify_all(partial), "Python must verify its own disclosure"

    return {
        "consent_token": token.to_dict(),
        "consent_signing_json": token.signing_bytes().decode("utf-8"),
        "consent_hash": token.content_hash(),
        "pur": {"entry": pur_entry, "signing_json": pur.signing_bytes().decode("utf-8")},
        "approval": approval,
        "approval_signing_json": EVL.approval_signing_bytes(approval).decode("utf-8"),
        "task_message": task_message,
        "task_hash": task_hash,
        "pkce": {"verifier": verifier, "challenge": PKCEChallenge.challenge_for(verifier)},
        "selective": {
            "disclosed": partial.disclosed, "commitmentHash": partial.commitment_hash,
            "redactedCount": partial.redacted_count, "policy": partial.policy,
            "salts": partial.salts, "proofs": partial.proofs, "leafCount": partial.leaf_count,
        },
    }


def render() -> str:
    # indent=1 and ASCII escapes, no trailing newline: same layout as the original file.
    return json.dumps(build(), indent=1, ensure_ascii=True)


if __name__ == "__main__":
    text = render()
    if "--check" in sys.argv:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current.strip() != text.strip():
            print(f"STALE: {OUT.name} differs from the Python reference output")
            sys.exit(1)
        print(f"OK: {OUT.name} matches the Python reference output")
    else:
        OUT.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {OUT} ({len(text)} bytes)")
