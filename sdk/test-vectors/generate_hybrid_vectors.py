"""Generate sdk/test-vectors/hybrid_signature_vectors.json (Ed25519 + ML-DSA-65).

Run from the repo root:  PYTHONPATH=sdk/python python sdk/test-vectors/generate_hybrid_vectors.py

Keys are derived from fixed seeds. ML-DSA signing is randomised (hedged), so regenerating
changes the signature bytes; every SDK must verify whatever is in the committed file.
"""
import json
from pathlib import Path

from ocp.ethics.post_quantum import (
    ClassicalAlgorithm, CryptographyPQProvider, HybridKeyPair, HybridSigner, PQAlgorithm,
    PQMigrationConfig, SecurityLevel, b64u_decode, b64u_encode, ed25519_sign,
)
from ocp.ethics.pq_signing import encode_signature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

OUT = Path(__file__).with_name("hybrid_signature_vectors.json")
MESSAGE = b"ocp hybrid signature vector: eal entry bytes"
SEEDS = {"A": (bytes(range(32)), bytes(range(32, 64))), "B": (bytes(range(64, 96)), bytes(range(96, 128)))}


def keypair(name):
    ed_seed, pq_seed = SEEDS[name]
    prov = CryptographyPQProvider()
    ed = Ed25519PrivateKey.from_private_bytes(ed_seed)
    from cryptography.hazmat.primitives import serialization as ser
    ed_pk = ed.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    priv_t, _ = prov._dsa_types(PQAlgorithm.ML_DSA_65)
    pq_pk = priv_t.from_seed_bytes(pq_seed).public_key().public_bytes_raw()
    return HybridKeyPair(ClassicalAlgorithm.ED25519, PQAlgorithm.ML_DSA_65, SecurityLevel.LEVEL_3,
                         ed_pk, ed_seed, pq_pk, pq_seed)


def main():
    prov = CryptographyPQProvider()
    signer = HybridSigner(PQMigrationConfig(phase=1), prov)
    a, b = keypair("A"), keypair("B")
    good = signer.sign(a, MESSAGE)
    good_str = encode_signature(good)
    d = good.to_dict()

    def variant(**over):
        x = dict(d)
        x.update(over)
        return json.dumps(x, separators=(",", ":"), sort_keys=True)

    def flip(b64, i=10):
        raw = bytearray(b64u_decode(b64))
        raw[i] ^= 1
        return b64u_encode(bytes(raw))

    pq_b64 = d["postQuantumSignature"]
    import base64
    ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    c_b64 = d["classicalSignature"]  # 64 bytes -> 86 chars, last char carries 4 unused (zero) bits
    noncanon_c = c_b64[:-1] + ALPHA[ALPHA.index(c_b64[-1]) | 1]
    assert noncanon_c != c_b64
    # prove the vector is meaningful: a lenient decoder maps it to the SAME bytes
    assert base64.urlsafe_b64decode(noncanon_c + "==") == b64u_decode(c_b64)
    try:
        b64u_decode(noncanon_c)
        raise SystemExit("strict decoder accepted a non-canonical encoding")
    except ValueError:
        pass

    legacy = ed25519_sign(a.classical_private_key, MESSAGE).hex()
    other_key_sig = encode_signature(signer.sign(b, MESSAGE))

    def case(cid, desc, signature, expected, phase, message=MESSAGE, legacy_opt=None, pq_only=False):
        return {"id": cid, "description": desc, "phase": phase, "message_hex": message.hex(),
                "signature": signature, "accept_legacy_ed25519": legacy_opt, "pq_only": pq_only, "expected": expected}

    cases = [
        case("valid-p1", "valid hybrid signature, phase 1", good_str, True, 1),
        case("valid-p2", "valid hybrid signature, phase 2", good_str, True, 2),
        case("valid-p3", "valid hybrid signature, phase 3", good_str, True, 3),
        case("wrong-message", "signature over a different message", good_str, False, 1, MESSAGE + b"x"),
        case("pq-stripped-p1", "PQ half removed, phase 1 needs both", variant(postQuantumSignature=""), False, 1),
        case("pq-stripped-p2", "PQ half removed, classical-only not accepted in phase 2",
             variant(postQuantumSignature=""), False, 2),
        case("pq-stripped-p3", "PQ half removed, phase 3", variant(postQuantumSignature=""), False, 3),
        case("pq-bitflip", "one bit flipped in the ML-DSA signature",
             variant(postQuantumSignature=flip(d["postQuantumSignature"])), False, 1),
        case("classical-bitflip", "one bit flipped in the Ed25519 signature",
             variant(classicalSignature=flip(d["classicalSignature"], 3)), False, 1),
        case("classical-stripped-p1", "Ed25519 half removed, phase 1 needs both",
             variant(classicalSignature=""), False, 1),
        case("classical-stripped-p3", "Ed25519 half removed, phase 3 requires both halves",
             variant(classicalSignature=""), False, 3),
        case("classical-stripped-p3-pq-only", "Ed25519 half removed, phase 3 with the explicit pq_only opt-in",
             variant(classicalSignature=""), True, 3, pq_only=True),
        case("classical-bitflip-p3", "one bit flipped in the Ed25519 signature, phase 3 requires both halves",
             variant(classicalSignature=flip(d["classicalSignature"], 3)), False, 3),
        case("classical-bitflip-p3-pq-only", "Ed25519 half corrupted, phase 3 with the explicit pq_only opt-in",
             variant(classicalSignature=flip(d["classicalSignature"], 3)), True, 3, pq_only=True),
        case("pq-stripped-p3-pq-only", "PQ half removed, pq_only does not rescue it",
             variant(postQuantumSignature=""), False, 3, pq_only=True),
        case("legacy-p1", "legacy bare-hex Ed25519 signature, phase 1", legacy, True, 1),
        case("legacy-p2", "legacy bare-hex Ed25519 signature, phase 2", legacy, True, 2),
        case("legacy-p3", "legacy bare-hex Ed25519 signature, phase 3 rejects", legacy, False, 3),
        case("legacy-forced-off", "legacy accepted by phase but policy forces it off", legacy, False, 1,
             legacy_opt=False),
        case("legacy-forced-on-p3", "legacy forced on overrides phase 3", legacy, True, 3, legacy_opt=True),
        case("alg-mismatch", "signature labelled ML-DSA-44", variant(postQuantumAlgorithm="ML-DSA-44"), False, 1),
        case("classical-alg-mismatch", "classical algorithm labelled Ed448",
             variant(classicalAlgorithm="Ed448"), False, 1),
        case("wrong-type", "type field is not OcpHybridSignature2026", variant(type="Other"), False, 1),
        case("other-signer", "valid hybrid signature by a different keypair", other_key_sig, False, 1),
        case("not-json", "garbage that is neither JSON nor legacy hex", "not a signature", False, 1),
        case("empty", "empty string", "", False, 1),
        case("bad-encoding-alphabet", "characters outside the base64url alphabet",
             variant(postQuantumSignature="!!!!"), False, 1),
        case("standard-base64-alphabet", "standard base64 '+' '/' instead of '-' '_'",
             variant(postQuantumSignature=pq_b64.replace("-", "+").replace("_", "/")
                     if ("-" in pq_b64 or "_" in pq_b64) else pq_b64 + "+"), False, 1),
        case("padded-encoding", "padded base64url is rejected (unpadded only)",
             variant(postQuantumSignature=pq_b64 + "="), False, 1),
        case("non-canonical-trailing-bits",
             "Ed25519 field with non-zero unused trailing bits: a lenient decoder reads the same bytes",
             variant(classicalSignature=noncanon_c), False, 1),
        case("null-signature-member-p3",
             "classicalSignature is JSON null; the PQ half is valid and phase 3 requires the classical half",
             variant(classicalSignature=None), False, 3),
        case("number-signature-member-p3", "classicalSignature is a JSON number, PQ half valid, phase 3",
             variant(classicalSignature=7), False, 3),
        case("number-signature-member", "postQuantumSignature is a JSON number",
             variant(postQuantumSignature=5), False, 1),
        case("absent-classical-member-p3", "classicalSignature member absent entirely, phase 3 requires both halves",
             json.dumps({k: v for k, v in d.items() if k != "classicalSignature"},
                        separators=(",", ":"), sort_keys=True), False, 3),
        case("absent-classical-member-p3-pq-only",
             "classicalSignature member absent, phase 3 with the explicit pq_only opt-in",
             json.dumps({k: v for k, v in d.items() if k != "classicalSignature"},
                        separators=(",", ":"), sort_keys=True), True, 3, pq_only=True),
        case("absent-classical-member-p1", "classicalSignature member absent, phase 1 needs both",
             json.dumps({k: v for k, v in d.items() if k != "classicalSignature"},
                        separators=(",", ":"), sort_keys=True), False, 1),
        case("legacy-hex-encoding", "previous (hex) field encoding is not accepted",
             variant(classicalSignature=good.classical_signature.hex(),
                     postQuantumSignature=good.pq_signature.hex()), False, 1),
        case("legacy-wrong-length", "legacy-looking hex with the wrong length", legacy[:-2], False, 1),
    ]
    doc = {
        "spec": "Hybrid signature string: compact JSON of HybridSignature.to_dict() (sorted keys, base64url fields) "
                "or legacy bare-hex Ed25519. See sdk/python/ocp/ethics/pq_signing.py.",
        "signature_type": "OcpHybridSignature2026",
        "classical_algorithm": "Ed25519",
        "pq_algorithm": "ML-DSA-65",
        "sizes": {"ed25519_signature": 64, "ml_dsa_65_public_key": 1952, "ml_dsa_65_signature": 3309},
        "field_encoding": "base64url, unpadded, strict (no padding, canonical trailing bits)",
        "key": {"classical_public_key_hex": a.classical_public_key.hex(),
                "pq_public_key_hex": a.pq_public_key.hex()},
        "message_hex": MESSAGE.hex(),
        "cases": cases,
    }
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes, {len(cases)} cases)")


if __name__ == "__main__":
    main()
