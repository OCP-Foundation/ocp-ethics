"""
Cascade Circuit Breaker — pauses propagation at 50+ agents/24h.
Ref: OCP Ethics Bible v2.1 §27
"""
from __future__ import annotations
import hashlib
import time
from dataclasses import dataclass, field
from ocp.ethics.constants import (
    CASCADE_THRESHOLD_AGENTS, CASCADE_THRESHOLD_HOURS, CASCADE_PAUSE_MINUTES
)


@dataclass
class CascadeEvent:
    """Record of a cascade trigger."""
    message_id: str
    agent_count: int
    triggered_at: float
    pause_until: float
    cleared: bool = False
    cleared_by: str | None = None


def content_key(content) -> str:
    """Stable key for message content (a sender-chosen message_id is trivially varied)."""
    if isinstance(content, str):
        content = content.encode("utf-8")
    return "sha256:" + hashlib.sha256(bytes(content)).hexdigest()


class CascadeCircuitBreaker:
    """
    Monitors message propagation velocity. Triggers pause at threshold.

    Propagation is tracked per KEY, where key is `content_hash` if the caller
    supplies one (recommended: see `content_key`) else the message_id.

    Usage:
        breaker = CascadeCircuitBreaker()
        breaker.record_propagation("msg-123", "did:ocp:mainnet:agent-abc")
        is_blocked = await breaker.check("msg-123")
    """
    MAX_TRACKED_KEYS = 50000

    def __init__(self, threshold_agents: int = CASCADE_THRESHOLD_AGENTS,
                 window_hours: int = CASCADE_THRESHOLD_HOURS,
                 pause_minutes: int = CASCADE_PAUSE_MINUTES,
                 clock=time.time):
        self.threshold = threshold_agents
        self.window = window_hours * 3600
        self.pause_duration = pause_minutes * 60
        self._clock = clock
        self._propagations: dict[str, list[tuple[str, float]]] = {}
        self._active_pauses: dict[str, CascadeEvent] = {}

    @staticmethod
    def _key(message_id: str, content_hash: str | None) -> str:
        return content_hash or message_id

    def _prune(self, key: str, now: float):
        entries = self._propagations.get(key)
        if entries is None:
            return
        cutoff = now - self.window
        entries = [(a, t) for a, t in entries if t > cutoff]
        if entries:
            self._propagations[key] = entries
        else:
            del self._propagations[key]

    def _evict_stale(self, now: float, room: int = 0):
        """Drop expired entries globally; if still too large evict least-recently-active keys."""
        for k in list(self._propagations):
            self._prune(k, now)
        for k, ev in list(self._active_pauses.items()):
            if ev.cleared or now >= ev.pause_until:
                del self._active_pauses[k]
        excess = len(self._propagations) + room - self.MAX_TRACKED_KEYS
        if excess > 0:
            order = sorted(self._propagations, key=lambda k: self._propagations[k][-1][1])
            for k in order[:excess]:
                del self._propagations[k]

    def record_propagation(self, message_id: str, agent_id: str,
                           content_hash: str | None = None):
        """Record that an agent has propagated a message."""
        now = self._clock()
        key = self._key(message_id, content_hash)
        if key not in self._propagations and len(self._propagations) >= self.MAX_TRACKED_KEYS:
            self._evict_stale(now, room=1)
        self._propagations.setdefault(key, []).append((agent_id, now))
        self._prune(key, now)

    async def check(self, message_id: str, content_hash: str | None = None) -> bool:
        """Check if message is paused. Returns True if blocked."""
        now = self._clock()
        key = self._key(message_id, content_hash)
        self._prune(key, now)

        event = self._active_pauses.get(key)
        if event is not None:
            if event.cleared:
                del self._active_pauses[key]
                self._propagations.pop(key, None)
                return False
            if now < event.pause_until:
                return True
            # pause expired: forget the stale propagation list so it cannot re-trigger
            del self._active_pauses[key]
            self._propagations.pop(key, None)
            return False

        entries = self._propagations.get(key, [])
        unique_agents = {a for a, _ in entries}
        if len(unique_agents) >= self.threshold:
            self._active_pauses[key] = CascadeEvent(
                message_id=key,
                agent_count=len(unique_agents),
                triggered_at=now,
                pause_until=now + self.pause_duration
            )
            return True

        return False

    def clear_pause(self, message_id: str, cleared_by: str,
                    content_hash: str | None = None):
        """Manually clear a cascade pause (originator confirmation).

        Resets the propagation history so the same stale entries cannot
        immediately re-trigger the breaker.
        """
        if not cleared_by or not isinstance(cleared_by, str):
            raise ValueError("cleared_by is required")
        key = self._key(message_id, content_hash)
        ev = self._active_pauses.get(key)
        if ev is not None:
            ev.cleared = True
            ev.cleared_by = cleared_by
            self._propagations.pop(key, None)

    def get_active_cascades(self) -> list[CascadeEvent]:
        now = self._clock()
        self._evict_stale(now)
        return [e for e in self._active_pauses.values()
                if not e.cleared and now < e.pause_until]
