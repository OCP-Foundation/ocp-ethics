"""Cross-language vectors for human-approval binding and tag normalisation.

Generate with ``python tests/test_core_vectors_approval.py --write``; replayed by pytest.
The files are normative for Go/Rust/TypeScript implementations (specs/CANONICAL.md
sections 8 and 9):

* sdk/test-vectors/approval_vectors.json
* sdk/test-vectors/tag_normalization_vectors.json
"""
import asyncio
import hashlib
import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "sdk", "python"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

from ocp.ethics.constants import (  # noqa: E402
    TAG_STRIP_CHARS, ascii_strip, domain_matches, normalize_tag, normalize_tags,
)
from ocp.ethics.eal import EAL, canonical_json  # noqa: E402
from ocp.ethics.evl import EVL  # noqa: E402
from ocp.ethics.consent import ConsentManager  # noqa: E402
from ocp.ethics.pur import PUR  # noqa: E402

APPROVAL_PATH = os.path.join(_ROOT, "sdk", "test-vectors", "approval_vectors.json")
NORMALIZE_PATH = os.path.join(_ROOT, "sdk", "test-vectors", "tag_normalization_vectors.json")

# Fixed Ed25519 test key (RFC 8032 deterministic signatures): seed = 00 01 .. 1f
SEED = bytes(range(32))
SENDER = "did:ocp:testnet:agent-sender01"
APPROVED_AT = "2026-11-05T12:00:00.000Z"
BASE_MESSAGE = {
    "message_id": "msg-vector-0001",
    "message_type": "task_request",
    "payload": {
        "constraints": {"required_capabilities": ["cap:robotics:control"],
                        "ethics": {"autonomous_execution": True}},
        "note": "café \U0001f600",
        "steps": 3,
        "dropped": None,
    },
}


def _key():
    sk = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, pub


def _approval(task_hash, message_id="msg-vector-0001", approver="op-001", approved_at=APPROVED_AT):
    sk, _ = _key()
    rec = {"approver_id": approver, "approved_at": approved_at, "method": "mfa_confirmed",
           "scope": "task-001", "message_id": message_id, "task_hash": task_hash}
    rec["signature"] = sk.sign(EVL.approval_signing_bytes(rec)).hex()
    return rec


def build_approval_vectors() -> dict:
    _, pub = _key()
    th = EVL.task_hash(BASE_MESSAGE)
    task_doc = {"message_type": BASE_MESSAGE["message_type"], "payload": BASE_MESSAGE["payload"]}
    good = _approval(th)
    signing = EVL.approval_signing_bytes(good)
    changed = json.loads(json.dumps(BASE_MESSAGE))
    changed["payload"]["steps"] = 4
    return {
        "spec": "specs/CANONICAL.md section 9 (Human approval binding)",
        "key": {"algorithm": "ed25519", "seed_hex": SEED.hex(), "public_key_hex": pub.hex(),
                "approver_id": "op-001"},
        "message": BASE_MESSAGE,
        "sender_agent_id": SENDER,
        "task_hash_input_canonical_json": canonical_json(task_doc),
        "task_hash": th,
        "approval": good,
        "signing_bytes_ascii": signing.decode("ascii"),
        "signing_bytes_hex": signing.hex(),
        "signature_hex": good["signature"],
        "replay_key_hex": hashlib.sha3_256(signing).hexdigest(),
        "changed_payload_task_hash": EVL.task_hash(changed),
        "reject_cases": [
            {"name": "wrong_message_id", "approval": _approval(th, message_id="msg-other"),
             "reason_contains": "different message"},
            {"name": "wrong_task_hash", "approval": _approval("ab" * 32),
             "reason_contains": "different task"},
            {"name": "missing_task_hash",
             "approval": {k: v for k, v in good.items() if k != "task_hash"},
             "reason_contains": "both message_id and task_hash"},
            {"name": "missing_message_id",
             "approval": {k: v for k, v in good.items() if k != "message_id"},
             "reason_contains": "both message_id and task_hash"},
            {"name": "self_approval", "approval": _approval(th, approver=SENDER),
             "reason_contains": "must differ"},
            {"name": "bad_signature", "approval": dict(good, signature="00" * 64),
             "reason_contains": "signature invalid"},
        ],
    }


NORMALIZE_INPUTS = [
    "healthcare", "  Healthcare  ", "HEALTHCARE.Oncology", " \t\n\r\f\vhealthcare\v\f\r\n\t ",
    "health care", "\x1chealthcare\x1d", "\x1ehealthcare\x1f", "\x00healthcare",
    " healthcare ", "\u0085healthcare\u0085", " healthcare ",
    "　healthcare", "﻿healthcare", "", "   ", "\x1c", "CAFÉ", "İstanbul",
    "ΑΣ", "ßeta", "K", "\U0001f600 OK",
]


def build_normalize_vectors() -> dict:
    return {
        "spec": "specs/CANONICAL.md section 8 (Tag normalisation)",
        "strip_set_codepoints": [ord(c) for c in TAG_STRIP_CHARS],
        "vectors": [{"input": s, "normalized": normalize_tag(s)} for s in NORMALIZE_INPUTS],
        "non_string_inputs_normalize_to_empty": True,
        "tag_list_vectors": [
            {"input": [" A ", "a", "", "B\t", "\x1ca"],
             "normalized": normalize_tags([" A ", "a", "", "B\t", "\x1ca"])},
        ],
    }


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ------------------------------------------------------------------ tests

def test_vector_files_match_implementation():
    assert _load(APPROVAL_PATH) == json.loads(json.dumps(build_approval_vectors())), \
        "stale: run python tests/test_core_vectors_approval.py --write"
    assert _load(NORMALIZE_PATH) == json.loads(json.dumps(build_normalize_vectors())), \
        "stale: run python tests/test_core_vectors_approval.py --write"


def test_approval_vector_hash_and_signing_bytes_replay():
    v = _load(APPROVAL_PATH)
    assert EVL.task_hash(v["message"]) == v["task_hash"]
    assert canonical_json({"message_type": v["message"]["message_type"],
                           "payload": v["message"]["payload"]}) == v["task_hash_input_canonical_json"]
    sb = EVL.approval_signing_bytes(v["approval"])
    assert sb.decode("ascii") == v["signing_bytes_ascii"] and sb.hex() == v["signing_bytes_hex"]
    assert v["signing_bytes_ascii"] == (
        '{"approved_at":"2026-11-05T12:00:00.000Z","approver_id":"op-001",'
        '"message_id":"msg-vector-0001","task_hash":"%s"}' % v["task_hash"])
    assert EVL.task_hash(v["message"]) != v["changed_payload_task_hash"]
    # signature verifies with the published public key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(v["key"]["public_key_hex"]))
    pk.verify(bytes.fromhex(v["signature_hex"]), sb)          # raises on failure


def _evl_for(v):
    pk_hex = v["key"]["public_key_hex"]
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))

    def verifier(data, sig, approver_id):
        try:
            pk.verify(bytes.fromhex(sig), data)
        except Exception:
            return False
        return approver_id == v["key"]["approver_id"]
    pur = PUR()
    pur.load_defaults()
    return EVL(pur=pur, eal=EAL("node-v", insecure_allow_unsigned=True), consent_mgr=ConsentManager(insecure_allow_unsigned=True),
               mode="standard", approval_verifier=verifier, approval_max_age_seconds=10 ** 9)


def _vector_message(v, approval):
    return {
        "message_id": v["message"]["message_id"], "message_type": v["message"]["message_type"],
        "sender": {"agent_id": v["sender_agent_id"]}, "receiver": {"agent_id": "did:ocp:testnet:r"},
        "payload": json.loads(json.dumps(v["message"]["payload"])),
        "metadata": {"tags": [], "ethics": {"human_approval": approval}},
    }


def test_approval_vector_accepted_then_replay_rejected_by_real_evl():
    v = _load(APPROVAL_PATH)

    async def run():
        evl = _evl_for(v)
        r1 = await evl.validate(_vector_message(v, v["approval"]))
        r2 = await evl.validate(_vector_message(v, v["approval"]))
        return r1, r2
    r1, r2 = asyncio.run(run())
    assert r1.status == "PASS", r1.reason
    assert r2.status == "REJECT" and "replay" in r2.reason


def test_replay_key_is_sha3_of_signing_bytes_not_signature():
    v = _load(APPROVAL_PATH)
    assert v["replay_key_hex"] == hashlib.sha3_256(bytes.fromhex(v["signing_bytes_hex"])).hexdigest()
    assert EVL.approval_replay_key(v["approval"]) == v["replay_key_hex"]
    assert v["replay_key_hex"] != v["signature_hex"]


def test_replay_rejected_for_signature_spelling_variants():
    v = _load(APPROVAL_PATH)
    sig = v["approval"]["signature"]
    for variant in (sig, sig.upper(), " " + sig, sig + "\n", " ".join([sig[:10], sig[10:]])):
        async def run():
            evl = _evl_for(v)
            r1 = await evl.validate(_vector_message(v, v["approval"]))
            r2 = await evl.validate(_vector_message(v, dict(v["approval"], signature=variant)))
            return r1, r2, evl
        r1, r2, evl = asyncio.run(run())
        assert r1.status == "PASS", r1.reason
        assert r2.status == "REJECT" and "replay" in r2.reason, (variant, r2.reason)
        assert list(evl._approval_seen) == [v["replay_key_hex"]]


def test_approval_vector_reject_cases_pin_the_failing_check():
    v = _load(APPROVAL_PATH)

    async def run(case):
        return await _evl_for(v).validate(_vector_message(v, case["approval"]))
    for case in v["reject_cases"]:
        r = asyncio.run(run(case))
        assert r.status == "REJECT", case["name"]
        assert case["reason_contains"] in r.reason, (case["name"], r.reason)


def test_normalize_vectors_replay():
    v = _load(NORMALIZE_PATH)
    assert v["strip_set_codepoints"] == [32, 9, 10, 13, 12, 11]
    for c in v["vectors"]:
        assert normalize_tag(c["input"]) == c["normalized"], repr(c["input"])
    for c in v["tag_list_vectors"]:
        assert normalize_tags(c["input"]) == c["normalized"]


def test_normalize_strips_only_ascii_whitespace():
    # U+001C..U+001F, NEL, NBSP, EM SPACE, IDEOGRAPHIC SPACE, BOM are NOT stripped
    for ch in ("\x1c", "\x1d", "\x1e", "\x1f", "\x85", "\xa0", " ", "　", "﻿", "\x00"):
        assert normalize_tag(ch + "healthcare" + ch) == ch + "healthcare" + ch
        assert normalize_tag(ch) == ch
    # all six ASCII whitespace characters are stripped from both ends
    for ch in " \t\n\r\f\v":
        assert normalize_tag(ch + "Healthcare" + ch) == "healthcare"
    assert normalize_tag(" \t\n\r\f\v") == ""
    assert normalize_tag("a b") == "a b"            # interior whitespace untouched
    assert ascii_strip("\x1c x \x1f") == "\x1c x \x1f"
    for junk in (None, 5, b"x", ["a"]):
        assert normalize_tag(junk) == ""


def test_domain_matching_uses_the_same_normalisation():
    assert domain_matches(" Healthcare.Imaging\t", "HEALTHCARE")
    assert not domain_matches("\x1chealthcare", "healthcare")     # control char is part of the tag
    assert domain_matches("İstanbul", "İstanbul")


if __name__ == "__main__":
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(APPROVAL_PATH), exist_ok=True)
        for path, data in ((APPROVAL_PATH, build_approval_vectors()),
                           (NORMALIZE_PATH, build_normalize_vectors())):
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                json.dump(data, f, indent=2, ensure_ascii=True)
                f.write("\n")
            print("wrote", path)
    else:
        print("use --write to regenerate the vector files")
