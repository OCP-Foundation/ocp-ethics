"""Selective Knowledge Disclosure — Partial sharing. Enhancement #23.

Commitment scheme: every field gets a random 128-bit salt; leaf = SHA-256 over
canonical JSON of [key, value, salt]; the commitment is the Merkle root over the
leaves ordered by key. Salting prevents brute-forcing redacted low-entropy
values from the commitment; Merkle paths let a verifier check any single
disclosed field against the commitment without learning the redacted ones.
"""
import hashlib, hmac, json, os
from dataclasses import dataclass, field

_FLAG_FIELDS = {
    "methodology": "share_methodology",
    "raw_data": "share_raw_data",
    "conclusions": "share_conclusions",
    "conclusion": "share_conclusions",
    "confidence": "share_confidence",
    "provenance": "share_provenance",
}


@dataclass
class DisclosurePolicy:
    share_conclusions:bool=True; share_methodology:bool=False; share_raw_data:bool=False
    share_confidence:bool=True; share_provenance:bool=True; redact_fields:list=field(default_factory=list)
    name:str="custom"

@dataclass
class PartialDisclosure:
    disclosed:dict; commitment_hash:str; redacted_count:int; policy:str
    salts:dict=field(default_factory=dict)      # salts for DISCLOSED fields only
    proofs:dict=field(default_factory=dict)     # key -> {"index": int, "path": [[side, hex], ...]}
    leaf_count:int=0


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")

def _leaf(key, value, salt_hex) -> bytes:
    return hashlib.sha256(b"\x00" + _canon([key, value, salt_hex])).digest()

def _node(l: bytes, r: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + l + r).digest()

def _build(leaves):
    """Return (root, levels). An odd trailing node is promoted unchanged."""
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        cur, nxt = levels[-1], []
        for i in range(0, len(cur), 2):
            nxt.append(_node(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i])
        levels.append(nxt)
    return levels[-1][0], levels

def _path(levels, index):
    path = []
    for level in levels[:-1]:
        sib = index ^ 1
        if sib < len(level):
            path.append(["L" if sib < index else "R", level[sib].hex()])
        index //= 2
    return path


class SelectiveDisclosureEngine:
    def _commit(self, knowledge: dict):
        if not isinstance(knowledge, dict) or not knowledge:
            raise ValueError("knowledge must be a non-empty dict")
        keys = sorted(knowledge)
        if not all(isinstance(k, str) for k in keys):
            raise TypeError("knowledge keys must be strings")
        salts = {k: os.urandom(16).hex() for k in keys}
        leaves = [_leaf(k, knowledge[k], salts[k]) for k in keys]
        root, levels = _build(leaves)
        return keys, salts, root, levels

    def disclose(self, knowledge, policy):
        keys, salts, root, levels = self._commit(knowledge)
        disclosed = {}; out_salts = {}; proofs = {}; redacted = 0
        for idx, k in enumerate(keys):
            flag = _FLAG_FIELDS.get(k)
            hidden = k in policy.redact_fields or (flag is not None and not getattr(policy, flag))
            if hidden:
                redacted += 1; continue
            disclosed[k] = knowledge[k]; out_salts[k] = salts[k]
            proofs[k] = {"index": idx, "path": _path(levels, idx)}
        return PartialDisclosure(disclosed, root.hex(), redacted, policy.name,
                                 out_salts, proofs, len(keys))

    @staticmethod
    def verify_field(partial: PartialDisclosure, key: str) -> bool:
        """Check that disclosed field `key` is consistent with the commitment."""
        try:
            value = partial.disclosed[key]
            proof = partial.proofs[key]
            node = _leaf(key, value, partial.salts[key])
            index = proof["index"]
            if not (0 <= index < partial.leaf_count):
                return False
            for side, h in proof["path"]:
                sib = bytes.fromhex(h)
                node = _node(sib, node) if side == "L" else _node(node, sib)
            return hmac.compare_digest(node.hex(), partial.commitment_hash)
        except (KeyError, TypeError, ValueError):
            return False

    def verify_all(self, partial: PartialDisclosure) -> bool:
        return all(self.verify_field(partial, k) for k in partial.disclosed)
