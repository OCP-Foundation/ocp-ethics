"""Cross-language EAL test vectors: generate (``python tests/test_core_eal_vectors.py --write``)
and replay (pytest). The vector file is normative for Go/Rust/TypeScript implementations;
see specs/CANONICAL.md."""
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "sdk", "python"))

from ocp.ethics.constants import format_timestamp, parse_timestamp  # noqa: E402
from ocp.ethics.eal import (  # noqa: E402
    EALEntry, ENTRY_FIELDS, GENESIS_HASH, canonical_hash, canonical_json,
)

VECTOR_PATH = os.path.join(_ROOT, "sdk", "test-vectors", "eal_vectors.json")
NODE = "did:ocp:testnet:node-vector01"


def _entry(**kw) -> dict:
    return dict(kw)


def build_vectors() -> dict:
    singles = [
        ("minimal_pass", _entry(
            eal_id="eal-00000000-0000-4000-8000-000000000001", prev_hash=GENESIS_HASH,
            timestamp="2026-11-05T12:00:00.000Z", message_id="msg-1", message_type="knowledge_share",
            sender="did:ocp:testnet:a", receiver="did:ocp:testnet:b",
            evl_checks_performed=["prohibited_use_scan", "consent_verification"],
            evl_result="PASS", warnings=[], node_id=NODE,
            power_dynamics_flag=False, notification_required=False)),
        ("none_fields_omitted", _entry(
            eal_id="eal-00000000-0000-4000-8000-000000000002", prev_hash=GENESIS_HASH,
            timestamp="2026-11-05T12:00:01.007Z", message_id="msg-2", message_type="task_request",
            sender="a", receiver="b", evl_checks_performed=[], evl_result="REJECT",
            evl_code=None, evl_reason=None, remediation_hint=None, warnings=[],
            node_id=NODE, cascade_event=None, sanctions_check=None,
            power_dynamics_flag=False, notification_required=False,
            generation_count_observed=None)),
        ("non_ascii_text", _entry(
            eal_id="eal-00000000-0000-4000-8000-000000000003", prev_hash="ab" * 32,
            timestamp="2026-11-05T12:00:02.120Z", message_id="msg-üñ-3", message_type="knowledge_share",
            sender="did:ocp:testnet:日本", receiver="b",
            evl_checks_performed=["prohibited_use_scan"], evl_result="REJECT",
            evl_code="EVL-003", evl_reason="Gesundheitsdaten ohne Einwilligung — éè \U0001f600 \"quoted\" back\\slash\ttab",
            remediation_hint="Obtain consent / <b>&amp;</b>", warnings=["wärning"],
            node_id=NODE, power_dynamics_flag=True, notification_required=True)),
        ("nested_objects_and_ints", _entry(
            eal_id="eal-00000000-0000-4000-8000-000000000004", prev_hash="cd" * 32,
            timestamp="2026-11-05T23:59:59.999Z", message_id="msg-4", message_type="cascade",
            sender="a", receiver="b", evl_checks_performed=["cascade_check"],
            evl_result="REJECT", evl_code="EVL-012", evl_reason="cascade", warnings=[],
            node_id=NODE,
            cascade_event={"z": 1, "a": {"nested": [3, 2, 1, {"k": "v", "dropped": None}], "flag": True},
                           "agent_count": 51, "none": None, "empty": {}, "list_with_null": [None, 1]},
            sanctions_check={"status": "clear", "lists": ["OFAC", "EU"]},
            generation_count_observed=0, power_dynamics_flag=False, notification_required=False)),
        ("signed_entry", _entry(
            eal_id="eal-00000000-0000-4000-8000-000000000005", prev_hash=GENESIS_HASH,
            timestamp="2026-11-05T12:00:05.500Z", message_id="msg-5", message_type="knowledge_share",
            sender="a", receiver="b", evl_checks_performed=["prohibited_use_scan"],
            evl_result="PASS", warnings=["advisory"], node_id=NODE,
            power_dynamics_flag=False, notification_required=False,
            signature="0123456789abcdef")),
    ]
    entry_vectors = []
    for name, e in singles:
        entry = EALEntry(**e)
        entry_vectors.append({
            "name": name,
            "entry": e,
            "canonical_json": entry.canonical_json(),
            "signing_json": entry.signing_bytes().decode("ascii"),
            "entry_hash": entry.compute_hash(),
        })

    chain_inputs = []
    prev = GENESIS_HASH
    chain = []
    for i, (res, code) in enumerate([("PASS", None), ("REJECT", "EVL-007"), ("PASS", None)], start=1):
        e = _entry(
            eal_id=f"eal-00000000-0000-4000-8000-00000000010{i}", prev_hash=prev,
            timestamp=f"2026-11-05T12:00:0{i}.000Z", message_id=f"msg-chain-{i}",
            message_type="knowledge_share", sender="did:ocp:testnet:a",
            receiver="did:ocp:testnet:b",
            evl_checks_performed=["prohibited_use_scan", "consent_verification"],
            evl_result=res, warnings=[], node_id=NODE,
            power_dynamics_flag=False, notification_required=False,
            signature=f"sig-{i}")
        if code:
            e["evl_code"] = code
            e["evl_reason"] = "Missing consent token for regulated domains: ['healthcare']"
        entry = EALEntry(**e)
        h = entry.compute_hash()
        chain.append({"entry": e, "canonical_json": entry.canonical_json(), "entry_hash": h})
        prev = h
    json_cases = []
    for name, obj in [
        ("key_ordering", {"b": 1, "a": 2, "A": 3, "é": 4}),
        ("unicode_escapes", {"s": "é中\U0001f600"}),
        ("control_and_del", {"s": "a\x00b\x1fc\x7fd\n\r\t\b\f/"}),
        ("none_omitted_in_objects_kept_in_arrays", {"a": None, "b": [None, {"c": None, "d": 1}]}),
        ("empty_containers", {"a": [], "b": {}}),
        ("big_and_negative_ints", {"a": -1, "b": 9007199254740991, "c": 0}),
    ]:
        json_cases.append({"name": name, "input": obj, "canonical_json": canonical_json(obj),
                           "sha3_256": canonical_hash(obj)})

    ts_cases = []
    for raw in ["2026-11-05T12:00:00+00:00", "2026-11-05T12:00:00Z", "2026-11-05T12:00:00.123456Z",
                "2026-11-05T14:00:00.9999+02:00", "2026-11-05T07:30:00.5-05:00"]:
        ts_cases.append({"input": raw, "canonical": format_timestamp(parse_timestamp(raw))})

    return {
        "spec": "specs/CANONICAL.md",
        "algorithm": "SHA3-256 hex over UTF-8 of canonical JSON",
        "genesis_prev_hash": GENESIS_HASH,
        "entry_fields": list(ENTRY_FIELDS),
        "timestamp_vectors": ts_cases,
        "canonical_json_vectors": json_cases,
        "entry_vectors": entry_vectors,
        "chain_vectors": {"genesis_prev_hash": GENESIS_HASH, "entries": chain, "head_hash": prev},
    }


def _load() -> dict:
    with open(VECTOR_PATH, encoding="utf-8") as f:
        return json.load(f)


# ------------------------------------------------------------------ tests

def test_vectors_file_matches_implementation():
    assert _load() == json.loads(json.dumps(build_vectors())), \
        "vector file stale: run python tests/test_core_eal_vectors.py --write"


def test_replay_canonical_json_and_hash():
    v = _load()
    for c in v["canonical_json_vectors"]:
        assert canonical_json(c["input"]) == c["canonical_json"], c["name"]
        digest = hashlib.sha3_256(c["canonical_json"].encode("utf-8")).hexdigest()
        assert digest == c["sha3_256"], c["name"]
        assert c["canonical_json"].isascii()


def test_replay_entry_vectors():
    v = _load()
    for e in v["entry_vectors"]:
        entry = EALEntry(**e["entry"])
        assert entry.canonical_json() == e["canonical_json"], e["name"]
        assert entry.compute_hash() == e["entry_hash"], e["name"]
        assert hashlib.sha3_256(e["canonical_json"].encode("utf-8")).hexdigest() == e["entry_hash"]
        assert json.loads(e["canonical_json"]).keys() <= set(v["entry_fields"])


def test_none_fields_are_omitted():
    v = {e["name"]: e for e in _load()["entry_vectors"]}
    cj = json.loads(v["none_fields_omitted"]["canonical_json"])
    for k in ("evl_code", "evl_reason", "remediation_hint", "cascade_event",
              "sanctions_check", "generation_count_observed", "signature"):
        assert k not in cj
    assert cj["power_dynamics_flag"] is False and cj["warnings"] == []


def test_signing_json_excludes_signature_hash_includes_it():
    v = {e["name"]: e for e in _load()["entry_vectors"]}["signed_entry"]
    assert "signature" not in json.loads(v["signing_json"])
    assert json.loads(v["canonical_json"])["signature"] == "0123456789abcdef"
    unsigned = dict(v["entry"])
    unsigned.pop("signature")
    assert EALEntry(**unsigned).compute_hash() != v["entry_hash"]


def test_replay_chain_links():
    ch = _load()["chain_vectors"]
    prev = ch["genesis_prev_hash"]
    assert prev == "0" * 64
    for item in ch["entries"]:
        assert item["entry"]["prev_hash"] == prev
        entry = EALEntry(**item["entry"])
        assert entry.canonical_json() == item["canonical_json"]
        assert entry.compute_hash() == item["entry_hash"]
        prev = item["entry_hash"]
    assert prev == ch["head_hash"]
    assert len(ch["entries"]) == 3


def test_replay_timestamps():
    for c in _load()["timestamp_vectors"]:
        assert format_timestamp(parse_timestamp(c["input"])) == c["canonical"]
        assert c["canonical"].endswith("Z") and len(c["canonical"]) == 24


if __name__ == "__main__":
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(VECTOR_PATH), exist_ok=True)
        with open(VECTOR_PATH, "w", encoding="utf-8", newline="\n") as f:
            json.dump(build_vectors(), f, indent=2, ensure_ascii=True, sort_keys=False)
            f.write("\n")
        print("wrote", VECTOR_PATH)
    else:
        print(json.dumps(build_vectors(), indent=2)[:500])
