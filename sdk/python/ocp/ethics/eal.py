"""
Ethics Audit Log (EAL) — Append-only, SHA-3-256 chained, signed log.
Ref: OCP Ethics Bible v2.1 §36

Every EVL decision (pass and reject) is recorded. Entries are chained
via SHA-3-256 hashes for tamper evidence. Minimum 365-day retention.

The canonical hash/serialisation is defined in specs/CANONICAL.md and
exercised by sdk/test-vectors/eal_vectors.json.

Integrity model
---------------
* ``entry_hash`` = SHA3-256 over the canonical JSON of ALL entry fields,
  including ``signature`` (so a signature cannot be swapped without breaking
  the chain).
* ``signature`` (when a signer is configured) covers the canonical JSON of
  every field except ``signature`` (which already contains ``prev_hash``).
* The chain head (hash + length) is tracked as an *anchor*; ``verify_chain``
  compares the recomputed head to it, detecting tail truncation and
  tampering with the last entry. Pin the anchor externally (``anchor()``)
  or persist it via ``storage.set_anchor`` for tamper evidence that survives
  a compromise of the in-memory chain.
"""
from __future__ import annotations
import asyncio
import copy
import hashlib
import inspect
import json
import logging
import uuid
from dataclasses import dataclass, field
from typing import Any
from ocp.ethics.constants import format_timestamp, utc_now_timestamp, parse_timestamp

logger = logging.getLogger(__name__)
from ocp.ethics.exceptions import EALIntegrityError

GENESIS_HASH = "0" * 64

# Fixed field set of the canonical entry (specs/CANONICAL.md).
ENTRY_FIELDS = (
    "eal_id", "prev_hash", "timestamp", "message_id", "message_type",
    "sender", "receiver", "evl_checks_performed", "evl_result", "evl_code",
    "evl_reason", "remediation_hint", "warnings", "node_id",
    "cascade_event", "sanctions_check", "power_dynamics_flag",
    "notification_required", "generation_count_observed", "signature",
)

# Fields callers may supply through ``EAL.log(**extra_fields)``.
ALLOWED_EXTRA_FIELDS = frozenset([
    "cascade_event", "sanctions_check", "power_dynamics_flag",
    "notification_required", "generation_count_observed",
])


# ---------------------------------------------------------------------------
# Canonical serialisation
# ---------------------------------------------------------------------------

def _prune(value: Any) -> Any:
    """Recursively drop None-valued object members; reject non-canonical types."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(f"canonical JSON requires string keys, got {type(k).__name__}")
            if v is None:
                continue
            out[k] = _prune(v)
        return out
    if isinstance(value, (list, tuple)):
        return [_prune(v) for v in value]
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        raise ValueError("floating point numbers are not permitted in canonical JSON")
    raise ValueError(f"unsupported type in canonical JSON: {type(value).__name__}")


def canonical_json(obj: Any) -> str:
    """Canonical JSON: sorted keys, (',', ':') separators, ensure_ascii, None omitted."""
    return json.dumps(_prune(obj), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False)


def canonical_hash(obj: Any) -> str:
    """SHA3-256 hex digest of the UTF-8 bytes of ``canonical_json(obj)``."""
    return hashlib.sha3_256(canonical_json(obj).encode("utf-8")).hexdigest()


@dataclass
class EALEntry:
    """A single entry in the Ethics Audit Log."""
    eal_id: str = ""
    prev_hash: str = ""
    timestamp: str = ""
    message_id: str = ""
    message_type: str = ""
    sender: str = ""
    receiver: str = ""
    evl_checks_performed: list[str] = field(default_factory=list)
    evl_result: str = ""  # "PASS" or "REJECT"
    evl_code: str | None = None
    evl_reason: str | None = None
    remediation_hint: str | None = None
    warnings: list[str] = field(default_factory=list)
    node_id: str = ""
    # Extended fields (v2.1)
    cascade_event: dict | None = None
    sanctions_check: dict | None = None
    power_dynamics_flag: bool = False
    notification_required: bool = False
    generation_count_observed: int | None = None
    signature: str | None = None

    def __post_init__(self):
        if not self.eal_id:
            self.eal_id = f"eal-{uuid.uuid4()}"
        if not self.timestamp:
            self.timestamp = utc_now_timestamp()
        else:
            dt = parse_timestamp(self.timestamp)
            if dt is not None:
                self.timestamp = format_timestamp(dt)
        if self.signature == "":
            self.signature = None

    # -- serialisation ------------------------------------------------------
    def to_dict(self) -> dict:
        """All fields, None omitted, deep-copied (includes signature if set)."""
        d = {name: copy.deepcopy(getattr(self, name)) for name in ENTRY_FIELDS}
        return {k: v for k, v in d.items() if v is not None}

    @classmethod
    def from_dict(cls, d: dict) -> "EALEntry":
        unknown = set(d) - set(ENTRY_FIELDS)
        if unknown:
            raise ValueError(f"unknown EAL entry fields: {sorted(unknown)}")
        return cls(**copy.deepcopy(d))

    def canonical_json(self) -> str:
        return canonical_json(self.to_dict())

    def signing_bytes(self) -> bytes:
        """Bytes covered by ``signature``: canonical JSON without the signature."""
        d = self.to_dict()
        d.pop("signature", None)
        return canonical_json(d).encode("utf-8")

    def compute_hash(self) -> str:
        """Entry hash (chain link): SHA3-256 of the canonical JSON incl. signature."""
        return canonical_hash(self.to_dict())


async def _maybe_await(value):
    if inspect.isawaitable(value):
        return await value
    return value


class InMemoryEALStorage:
    """Reference storage backend (append-only list + anchor)."""

    def __init__(self):
        self.entries: list[dict] = []
        self._anchor: dict | None = None

    async def append(self, entry: EALEntry):
        self.entries.append(entry.to_dict())

    async def load(self) -> list[EALEntry]:
        return [EALEntry.from_dict(d) for d in self.entries]

    async def get_anchor(self):
        return copy.deepcopy(self._anchor)

    async def set_anchor(self, anchor: dict):
        self._anchor = copy.deepcopy(anchor)


class EAL:
    """
    Ethics Audit Log — append-only, chained, signed.

    Usage:
        eal = EAL(node_id="did:ocp:mainnet:node-001", signer=sign_fn, verifier=verify_fn)
        await eal.log(message_id=..., evl_result=result)
        entries = await eal.query(sender="did:ocp:...", limit=100)

    ``signer``:   fn(bytes) -> str (sync or async). REQUIRED unless ``insecure_allow_unsigned=True``
                  (tests only); use ``PostQuantumSuite.eal(node_id)`` for hybrid signing.
    ``verifier``: fn(bytes, signature: str) -> bool (sync or async). When set,
                  ``verify_chain`` requires every entry to carry a valid signature.
    ``storage``:  object with ``async append(entry)`` and optionally
                  ``async load() -> list`` plus ``get_anchor()/set_anchor(dict)``.
                  Call ``await eal.load()`` at startup (``log`` does it lazily).
    """

    def __init__(self, node_id: str, signer=None, storage=None, verifier=None, *,
                 insecure_allow_unsigned: bool = False):
        if signer is None:
            if not insecure_allow_unsigned:
                raise ValueError(
                    "EAL requires a signer: every entry must be signed (hybrid Ed25519+ML-DSA by default). "
                    "Pass signer=suite.sign (see PostQuantumSuite / suite.eal(node_id)). "
                    "For tests only, insecure_allow_unsigned=True writes unsigned entries.")
            logger.warning("EAL %s created with insecure_allow_unsigned=True: entries will NOT be signed", node_id)
        self.node_id = node_id
        self.signer = signer
        self.verifier = verifier
        self.storage = storage
        self._chain: list[EALEntry] = []
        self._last_hash = GENESIS_HASH
        self._anchor: dict = {"head": GENESIS_HASH, "length": 0}
        self._lock = asyncio.Lock()
        self._loaded = storage is None

    # -- startup ------------------------------------------------------------
    async def load(self):
        """Load chain + anchor from storage and resume from the persisted head."""
        async with self._lock:
            await self._load_locked()

    async def _load_locked(self):
        if self._loaded:
            return
        st = self.storage
        entries = []
        if hasattr(st, "load"):
            entries = [e if isinstance(e, EALEntry) else EALEntry.from_dict(e)
                       for e in await _maybe_await(st.load())]
        persisted_anchor = None
        if hasattr(st, "get_anchor"):
            persisted_anchor = await _maybe_await(st.get_anchor())
        self._chain = entries
        self._last_hash = entries[-1].compute_hash() if entries else GENESIS_HASH
        self._anchor = {"head": self._last_hash, "length": len(entries)}
        if persisted_anchor:
            self._check_against_anchor(persisted_anchor)
        await self._verify_entries()
        self._loaded = True

    # -- logging ------------------------------------------------------------
    async def log(self, message_id: str, message_type: str,
                  sender: str, receiver: str, evl_result,
                  **extra_fields) -> EALEntry:
        """Append a new entry to the log (serialised by a lock: no chain forks)."""
        bad = set(extra_fields) - ALLOWED_EXTRA_FIELDS
        if bad:
            raise ValueError(f"fields may not be supplied to EAL.log: {sorted(bad)}")

        async with self._lock:
            await self._load_locked()
            code = getattr(evl_result, "code", None)
            entry = EALEntry(
                prev_hash=self._last_hash,
                message_id=message_id,
                message_type=message_type,
                sender=sender,
                receiver=receiver,
                evl_checks_performed=list(getattr(evl_result, "checks_performed", []) or []),
                evl_result=evl_result.status if hasattr(evl_result, "status") else str(evl_result),
                evl_code=(code.value if hasattr(code, "value") else code) or None,
                evl_reason=getattr(evl_result, "reason", None),
                remediation_hint=getattr(evl_result, "remediation", None),
                warnings=list(getattr(evl_result, "warnings", []) or []),
                node_id=self.node_id,
                **copy.deepcopy(extra_fields),
            )
            if self.signer:
                sig = await _maybe_await(self.signer(entry.signing_bytes()))
                if not isinstance(sig, str) or not sig:
                    # A signer that "succeeds" with nothing must not silently produce an unsigned entry.
                    raise ValueError("EAL signer returned an empty or non-string signature; entry not written")
                entry.signature = sig
            new_hash = entry.compute_hash()  # also validates canonical types

            # Persist first: if storage fails nothing in memory changes.
            if self.storage:
                await self.storage.append(entry)
            self._chain.append(entry)
            self._last_hash = new_hash
            self._anchor = {"head": new_hash, "length": len(self._chain)}
            if self.storage and hasattr(self.storage, "set_anchor"):
                await _maybe_await(self.storage.set_anchor(dict(self._anchor)))
            return entry

    # -- verification -------------------------------------------------------
    def anchor(self) -> dict:
        """Current (head hash, length) — pin this externally."""
        return dict(self._anchor)

    def _check_against_anchor(self, anchor: dict):
        head, length = anchor.get("head"), anchor.get("length")
        if length is None or head is None:
            raise EALIntegrityError("Malformed anchor")
        actual_head = self._chain[-1].compute_hash() if self._chain else GENESIS_HASH
        if len(self._chain) < length:
            raise EALIntegrityError(
                f"Chain truncated: {len(self._chain)} entries, anchor expects {length}")
        if len(self._chain) == length and actual_head != head:
            raise EALIntegrityError("Chain head does not match anchor (last entry altered)")
        if len(self._chain) > length:
            # entries beyond the anchor are legitimate appends only if the entry
            # at ``length`` links to the anchored head.
            link = self._chain[length].prev_hash
            if link != head:
                raise EALIntegrityError("Chain does not extend anchored head")

    async def _verify_entries(self):
        prev_hash = GENESIS_HASH
        for entry in self._chain:
            if entry.prev_hash != prev_hash:
                raise EALIntegrityError(
                    f"Chain break at {entry.eal_id}: expected prev_hash "
                    f"{prev_hash[:16]}..., got {str(entry.prev_hash)[:16]}..."
                )
            if self.verifier is not None:
                ok = False
                if entry.signature:
                    try:
                        ok = bool(await _maybe_await(
                            self.verifier(entry.signing_bytes(), entry.signature)))
                    except Exception:
                        ok = False
                if not ok:
                    raise EALIntegrityError(f"Invalid or missing signature at {entry.eal_id}")
            prev_hash = entry.compute_hash()
        return prev_hash

    async def verify_chain(self, anchor: dict | None = None) -> bool:
        """Verify linkage, signatures (if a verifier is configured) and the head.

        ``anchor=None`` (default) uses the *tracked in-memory* anchor, which is
        only as trustworthy as this process: it cannot detect an attacker who
        rewrote both the chain and the tracked anchor. For real tamper evidence
        pass an externally pinned ``{"head": ..., "length": ...}``. An explicitly
        empty/falsy anchor (e.g. ``{}``) raises ValueError rather than silently
        falling back to the tracked anchor.
        Raises EALIntegrityError on any failure.
        """
        if anchor is not None and (not isinstance(anchor, dict) or not anchor):
            raise ValueError("anchor must be a non-empty {'head','length'} dict or None")
        async with self._lock:
            head = await self._verify_entries()
            if head != self._last_hash:
                raise EALIntegrityError(
                    "Chain head mismatch: last entry altered or tail truncated")
            self._check_against_anchor(self._anchor if anchor is None else anchor)
            return True

    # -- queries ------------------------------------------------------------
    async def query(self, sender: str = None, receiver: str = None,
                    evl_result: str = None, limit: int = 100,
                    since: str = None) -> list[EALEntry]:
        """Query the EAL with filters (newest first). Returns copies."""
        if limit <= 0:
            return []
        since_dt = parse_timestamp(since) if since else None
        results = []
        for entry in reversed(list(self._chain)):
            if sender and entry.sender != sender:
                continue
            if receiver and entry.receiver != receiver:
                continue
            if evl_result and entry.evl_result != evl_result:
                continue
            if since:
                ts = parse_timestamp(entry.timestamp)
                if since_dt is not None and ts is not None:
                    if ts < since_dt:
                        break
                elif entry.timestamp < since:
                    break
            results.append(copy.deepcopy(entry))
            if len(results) >= limit:
                break
        return results

    @property
    def length(self) -> int:
        return len(self._chain)

    @property
    def last_entry(self) -> EALEntry | None:
        return self._chain[-1] if self._chain else None
