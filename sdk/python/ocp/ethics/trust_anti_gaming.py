"""
Trust Score Anti-Gaming Detection.
Ref: Integration Spec INT-008, Ethics Bible §7 L2-E01

Detects: vouch trading, sybil vouching, trust score inflation.
"""
from __future__ import annotations
import time
from collections import defaultdict
from dataclasses import dataclass
from ocp.ethics.constants import (
    VOUCH_TRADING_WINDOW_HOURS, VOUCH_TRADING_FLAG_THRESHOLD,
    TRUST_SCORE_ANOMALY_THRESHOLD, TRUST_SCORE_ANOMALY_DAYS
)


@dataclass
class AntiGamingFlag:
    flag_type: str  # "vouch_trading", "sybil_vouching", "trust_inflation"
    agent_id: str
    details: str
    timestamp: float = 0.0
    auto_invalidated: bool = False


class TrustAntiGaming:
    """
    Monitors trust score integrity.

    Usage:
        monitor = TrustAntiGaming()
        flags = monitor.check_vouch(attester_id, subject_id, attester_ip, attester_org)
        flags = monitor.check_trust_change(agent_id, old_score, new_score)
    """

    RETENTION_SECONDS = 30 * 86400
    MAX_VOUCHES_PER_AGENT = 1000
    MAX_TRUST_HISTORY = 1000
    MAX_AGENTS = 50000
    MAX_FLAGS = 10000

    def __init__(self):
        self._vouches: dict[str, list[tuple[str, float]]] = defaultdict(list)
        # keyed by the EXACT unordered pair (sorted tuple), never by substring-searchable text
        self._reciprocals: dict[tuple[str, str], list[float]] = defaultdict(list)
        self._trust_history: dict[str, list[tuple[float, float]]] = defaultdict(list)
        self._flags: list[AntiGamingFlag] = []

    def check_vouch(self, attester_id: str, subject_id: str,
                    attester_ip: str = None, attester_org: str = None,
                    subject_ip: str = None, subject_org: str = None) -> list[AntiGamingFlag]:
        """Check a vouch for gaming patterns. Returns list of flags (empty = clean)."""
        now = time.time()
        flags = []
        if not isinstance(attester_id, str) or not isinstance(subject_id, str) or not attester_id or not subject_id:
            raise ValueError("attester_id and subject_id must be non-empty strings")

        if attester_id == subject_id:
            flag = AntiGamingFlag("sybil_vouching", attester_id, "Self-vouch", now, True)
            self._remember_flags([flag])
            return [flag]

        # Record vouch (bounded: drop entries beyond retention and cap per agent)
        if attester_id not in self._vouches and len(self._vouches) >= self.MAX_AGENTS:
            self._vouches.pop(next(iter(self._vouches)))
        history = [(s, t) for s, t in self._vouches[attester_id] if now - t < self.RETENTION_SECONDS]
        history.append((subject_id, now))
        self._vouches[attester_id] = history[-self.MAX_VOUCHES_PER_AGENT:]

        # Check reciprocal vouching (vouch trading)
        window = VOUCH_TRADING_WINDOW_HOURS * 3600
        pair_key = tuple(sorted([attester_id, subject_id]))

        recent_reverse = [
            t for s, t in self._vouches.get(subject_id, [])
            if s == attester_id and now - t < window
        ]
        if recent_reverse:
            self._reciprocals[pair_key].append(now)
            self._reciprocals[pair_key] = [t for t in self._reciprocals[pair_key]
                                           if now - t < self.RETENTION_SECONDS]
            flags.append(AntiGamingFlag(
                flag_type="vouch_trading",
                agent_id=attester_id,
                details=f"Reciprocal vouch with {subject_id} within {VOUCH_TRADING_WINDOW_HOURS}h",
                timestamp=now
            ))

            # Check if this agent has too many reciprocal pairs
            agent_reciprocals = sum(
                1 for k, times in self._reciprocals.items()
                if attester_id in k and any(now - t < 30 * 86400 for t in times)  # k is a tuple: exact match
            )
            if agent_reciprocals >= VOUCH_TRADING_FLAG_THRESHOLD:
                flags.append(AntiGamingFlag(
                    flag_type="vouch_trading",
                    agent_id=attester_id,
                    details=f"{agent_reciprocals} reciprocal pairs in 30 days — vouches auto-invalidated",
                    timestamp=now,
                    auto_invalidated=True
                ))

        # Check sybil vouching (same IP or org)
        if attester_ip and subject_ip and attester_ip == subject_ip:
            flags.append(AntiGamingFlag(
                flag_type="sybil_vouching",
                agent_id=attester_id,
                details=f"Same IP range as subject {subject_id} — vouch weighted 0.1x",
                timestamp=now
            ))

        if attester_org and subject_org and attester_org == subject_org:
            flags.append(AntiGamingFlag(
                flag_type="sybil_vouching",
                agent_id=attester_id,
                details=f"Same organization as subject {subject_id} — vouch weighted 0.1x",
                timestamp=now
            ))

        self._remember_flags(flags)
        return flags

    def _remember_flags(self, flags):
        self._flags.extend(flags)
        if len(self._flags) > self.MAX_FLAGS:
            self._flags = self._flags[-self.MAX_FLAGS // 2:]

    def get_vouch_weight(self, attester_id: str, subject_id: str,
                         attester_ip: str = None, attester_org: str = None,
                         subject_ip: str = None, subject_org: str = None) -> float:
        """Return the effective weight of a vouch (1.0 normal, 0.1 for sybil)."""
        if attester_ip and subject_ip and attester_ip == subject_ip:
            return 0.1
        if attester_org and subject_org and attester_org == subject_org:
            return 0.1
        return 1.0

    def check_trust_change(self, agent_id: str, old_score: float,
                           new_score: float) -> AntiGamingFlag | None:
        """Flag anomalous trust score increases."""
        now = time.time()
        for sc in (old_score, new_score):
            if isinstance(sc, bool) or not isinstance(sc, (int, float)) or sc != sc:
                raise ValueError("trust scores must be finite numbers")
        if agent_id not in self._trust_history and len(self._trust_history) >= self.MAX_AGENTS:
            self._trust_history.pop(next(iter(self._trust_history)))
        # Record old score if this is the first observation
        if not self._trust_history[agent_id]:
            self._trust_history[agent_id].append((old_score, now - 1))
        self._trust_history[agent_id].append((new_score, now))

        # Check 30-day window; keep history bounded to the window and a hard cap
        window = TRUST_SCORE_ANOMALY_DAYS * 86400
        history = [(s, t) for s, t in self._trust_history[agent_id] if now - t < window]
        history = history[-self.MAX_TRUST_HISTORY:]
        self._trust_history[agent_id] = history
        scores_in_window = history

        if len(scores_in_window) >= 2:
            earliest = min(scores_in_window, key=lambda x: x[1])
            increase = new_score - earliest[0]
            if increase > TRUST_SCORE_ANOMALY_THRESHOLD:
                flag = AntiGamingFlag(
                    flag_type="trust_inflation",
                    agent_id=agent_id,
                    details=f"Trust score increased {increase:.2f} in {TRUST_SCORE_ANOMALY_DAYS} days (threshold: {TRUST_SCORE_ANOMALY_THRESHOLD})",
                    timestamp=now
                )
                self._remember_flags([flag])
                return flag
        return None

    @property
    def all_flags(self) -> list[AntiGamingFlag]:
        return list(self._flags)
