"""Event-Driven Architecture — Pub/sub for real-time networks. Enhancement #24."""
import logging
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field

from ocp.ethics.constants import utc_now_timestamp

logger = logging.getLogger(__name__)

DEFAULT_MAX_LOG = 10_000


@dataclass
class OCPEvent:
    event_type: str
    source: str
    data: dict = field(default_factory=dict)
    timestamp: str = ""
    event_id: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = utc_now_timestamp()
        if not self.event_id:
            self.event_id = f"evt-{uuid.uuid4()}"


class EventType:
    KNOWLEDGE_SHARED = "knowledge.shared"
    TRUST_CHANGED = "trust.changed"
    BOND_FORMED = "bond.formed"
    BOND_REVOKED = "bond.revoked"
    CASCADE_TRIGGERED = "cascade.triggered"
    PUR_UPDATED = "pur.updated"
    EVL_REJECTION = "evl.rejection"
    DECOMMISSION = "decommission.notice"


@dataclass
class Subscription:
    subscription_id: str
    subscriber: str
    event_types: list = field(default_factory=list)
    filters: dict = field(default_factory=dict)
    # NOTE: webhook_url is stored metadata only. EventBus performs in-process
    # dispatch and never calls it; a transport layer may read it to deliver
    # events out-of-process.
    webhook_url: str = ""
    active: bool = True


class EventBus:
    """In-process pub/sub.

    Delivery model: a handler registered with ``on(event_type, handler)`` is
    invoked exactly once per published event, provided at least one active
    subscription matches the event; it receives the first matching
    subscription as its second argument. A failing handler is logged and
    recorded in ``handler_errors`` and never prevents other handlers running
    nor breaks ``publish``.
    """

    def __init__(self, max_log: int = DEFAULT_MAX_LOG):
        self._subs = {}
        self._handlers = defaultdict(list)
        self._log = deque(maxlen=max_log)
        self.handler_errors = deque(maxlen=1000)

    def subscribe(self, subscriber, event_types, filters=None, webhook_url=""):
        s = Subscription(f"sub-{uuid.uuid4()}", subscriber, list(event_types),
                         dict(filters or {}), webhook_url)
        self._subs[s.subscription_id] = s
        return s

    def unsubscribe(self, sid):
        s = self._subs.pop(sid, None)
        if s is not None:
            s.active = False

    def on(self, event_type, handler):
        self._handlers[event_type].append(handler)

    @staticmethod
    def _matches(s, event) -> bool:
        if not s.active or event.event_type not in s.event_types:
            return False
        data = event.data if isinstance(event.data, dict) else {}
        return all(data.get(k) == v for k, v in s.filters.items())

    async def publish(self, event):
        self._log.append(event)
        matching = [s for s in list(self._subs.values()) if self._matches(s, event)]
        if not matching:
            return
        for h in list(self._handlers.get(event.event_type, [])):
            try:
                result = h(event, matching[0])
                if hasattr(result, "__await__"):
                    await result
            except Exception as exc:  # isolate handler failures
                logger.exception("event handler failed for %s", event.event_type)
                self.handler_errors.append((event.event_id, repr(exc)))

    def get_events(self, event_type=None, limit=100):
        if limit <= 0:
            return []
        evts = list(self._log)
        if event_type:
            evts = [e for e in evts if e.event_type == event_type]
        return evts[-limit:]
