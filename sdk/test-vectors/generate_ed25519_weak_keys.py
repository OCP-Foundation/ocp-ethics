"""Generate sdk/test-vectors/ed25519_weak_key_vectors.json: every Ed25519 public-key encoding of a SMALL-ORDER point.

Pure standard library (no crypto packages): it enumerates the 8-torsion subgroup of edwards25519 with a
reference implementation of the curve arithmetic (RFC 8032 section 5.1), then adds the non-canonical aliases
(y + p when it still fits in 255 bits) and the "negative zero" sign-bit variants that lenient (ZIP-215 style)
decoders accept. 14 encodings in total.

With any such key A, the signature R = identity, S = 0 is a valid forgery for a message whenever k*A = identity
(always for A = identity), so a verifier that accepts these keys can be made to accept forged signatures.
Every SDK must REJECT all of them. Run from the repo root:  python sdk/test-vectors/generate_ed25519_weak_keys.py
"""
import json
from pathlib import Path

P = 2**255 - 19
D = (-121665 * pow(121666, -1, P)) % P
L = 2**252 + 27742317777372353535851937790883648493
SQRT_M1 = pow(2, (P - 1) // 4, P)
OUT = Path(__file__).with_name("ed25519_weak_key_vectors.json")


def add(a, b):
    x1, y1 = a
    x2, y2 = b
    t = D * x1 * x2 * y1 * y2
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def mul(k, point):
    acc = (0, 1)
    while k:
        if k & 1:
            acc = add(acc, point)
        point = add(point, point)
        k >>= 1
    return acc


def recover_x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    return x if x & 1 == sign else (-x) % P


def main():
    torsion = {(0, 1)}
    for y in range(2, 400):
        for sign in (0, 1):
            x = recover_x(y, sign)
            if x is not None:
                torsion.add(mul(L, (x, y)))  # [L]P lies in the 8-torsion subgroup
    assert len(torsion) == 8 and all(mul(8, t) == (0, 1) for t in torsion)
    keys = set()
    for x, y in torsion:
        for yy in (y, y + P):
            if yy >= 2**255:
                continue
            for sign in (0, 1):
                if x == 0 or x & 1 == sign:
                    keys.add((yy | (sign << 255)).to_bytes(32, "little"))
    keys = sorted(keys)
    assert len(keys) == 14
    doc = {
        "spec": "All Ed25519 public-key encodings of small-order points (8-torsion subgroup plus non-canonical aliases). "
                "With such a key the signature R=identity, S=0 forges a signature, so every SDK must refuse them.",
        "generator": "sdk/test-vectors/generate_ed25519_weak_keys.py (standard library only)",
        "message_hex": b"entry bytes".hex(),
        "signature_hex": (bytes([1]) + bytes(63)).hex(),
        "public_keys_hex": [k.hex() for k in keys],
    }
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(keys)} keys)")


if __name__ == "__main__":
    main()
