"""Fine-Grained Authorization — Roles, leases, delegation. Enhancement #9.

Security model:
  * Leases can only be issued by a configured ROOT authority or by an agent that
    itself holds a valid, delegatable lease covering the capability.
  * A child lease never outlives its parent, never carries a higher role than the
    parent, and is revoked when the parent is revoked.
  * Capability matching is exact, or a lease capability of the form ``prefix:*``
    which covers ``prefix:<anything>``. A bare ``*`` is only usable by roots.
"""
import math, time, uuid
from dataclasses import dataclass, field
from enum import Enum


class Role(str, Enum):
    VIEWER = "viewer"; CONTRIBUTOR = "contributor"; ADMINISTRATOR = "administrator"

_ROLE_RANK = {Role.VIEWER.value: 1, Role.CONTRIBUTOR.value: 2, Role.ADMINISTRATOR.value: 3}


def _role_value(role) -> str:
    v = role.value if isinstance(role, Role) else role
    if v not in _ROLE_RANK:
        raise ValueError(f"invalid role: {role!r}")
    return v


def capability_covers(held: str, wanted: str) -> bool:
    """Does a lease for `held` authorise `wanted`? (exact or ``prefix:*`` wildcard)"""
    if not isinstance(held, str) or not isinstance(wanted, str) or not held or not wanted:
        return False
    if held == wanted:
        return True
    if held == "*":
        return True
    if held.endswith(":*"):
        prefix = held[:-1]  # keep the trailing ':'
        if "*" in prefix:
            return False
        return wanted.startswith(prefix) and (wanted != prefix)
    return False


@dataclass
class CapabilityLease:
    lease_id: str = ""; capability: str = ""; granted_to: str = ""; granted_by: str = ""; role: str = "contributor"
    valid_from: float = 0; valid_until: float = 0; delegatable: bool = False
    parent_lease_id: str = ""
    def __post_init__(self):
        if not self.lease_id: self.lease_id = f"lease-{uuid.uuid4()}"
        if not self.valid_from: self.valid_from = time.time()
        if not self.valid_until: self.valid_until = self.valid_from + 30 * 86400
    def is_valid(self, now: float = None):
        now = time.time() if now is None else now
        return self.valid_from <= now <= self.valid_until


class AuthorizationManager:
    def __init__(self, root_authorities=None):
        """root_authorities: agent ids allowed to issue leases without holding one."""
        self._leases: dict = {}
        self._roots = set(root_authorities or [])

    def add_root_authority(self, agent_id: str):
        self._roots.add(agent_id)

    def is_root(self, agent_id: str) -> bool:
        return agent_id in self._roots

    # -- internals --
    def _new_id(self) -> str:
        while True:
            lid = f"lease-{uuid.uuid4()}"
            if lid not in self._leases:
                return lid

    def _delegating_lease(self, agent_id, capability, now):
        """Best (highest-role, longest-lived) valid delegatable lease of agent covering capability."""
        best = None
        for l in self._leases.values():
            if (l.granted_to == agent_id and l.delegatable and l.is_valid(now)
                    and capability_covers(l.capability, capability)):
                if best is None or (_ROLE_RANK[l.role], l.valid_until) > (_ROLE_RANK[best.role], best.valid_until):
                    best = l
        return best

    def purge_expired(self) -> int:
        now = time.time()
        dead = [k for k, l in self._leases.items() if now > l.valid_until]
        for k in dead:
            del self._leases[k]
        return len(dead)

    # -- API --
    def grant_lease(self, capability, granted_to, granted_by, duration_days=30,
                    role="contributor", delegatable=False):
        if not (isinstance(capability, str) and capability and isinstance(granted_to, str) and granted_to
                and isinstance(granted_by, str) and granted_by):
            raise ValueError("capability, granted_to and granted_by must be non-empty strings")
        role = _role_value(role)
        try:
            duration = float(duration_days)
        except (TypeError, ValueError):
            raise ValueError("duration_days must be a number")
        if not math.isfinite(duration) or duration <= 0:
            raise ValueError("duration_days must be positive and finite")
        self.purge_expired()
        now = time.time()
        valid_until = now + duration * 86400
        parent_id = ""
        if capability == "*" and not self.is_root(granted_by):
            raise PermissionError("only a root authority may grant the global wildcard")
        if not self.is_root(granted_by):
            parent = self._delegating_lease(granted_by, capability, now)
            if parent is None:
                raise PermissionError(f"{granted_by} holds no delegatable lease for {capability}")
            if _ROLE_RANK[role] > _ROLE_RANK[parent.role]:
                raise PermissionError("cannot grant a role higher than the granter's own")
            valid_until = min(valid_until, parent.valid_until)
            parent_id = parent.lease_id
        l = CapabilityLease(lease_id=self._new_id(), capability=capability, granted_to=granted_to,
                            granted_by=granted_by, role=role, valid_from=now, valid_until=valid_until,
                            delegatable=bool(delegatable), parent_lease_id=parent_id)
        self._leases[l.lease_id] = l
        return l

    def check_permission(self, agent_id, capability, required_role=None):
        need = _ROLE_RANK[_role_value(required_role)] if required_role is not None else 0
        now = time.time()
        for l in self._leases.values():
            if (l.granted_to == agent_id and l.is_valid(now) and _ROLE_RANK[l.role] >= need
                    and capability_covers(l.capability, capability)):
                return True, None
        return False, f"No valid lease for {capability}"

    def revoke_lease(self, lid, revoked_by):
        """Revoke a lease (and everything delegated from it). Requires authority.

        Authorised: a root, the original granter, or an administrator holding a
        delegatable lease covering the capability. Returns False if unknown.
        """
        l = self._leases.get(lid)
        if l is None:
            return False
        now = time.time()
        allowed = self.is_root(revoked_by) or l.granted_by == revoked_by
        if not allowed:
            adm = self._delegating_lease(revoked_by, l.capability, now)
            allowed = adm is not None and adm.role == Role.ADMINISTRATOR.value
        if not allowed:
            raise PermissionError(f"{revoked_by} may not revoke {lid}")
        todo = [lid]
        while todo:
            cur = todo.pop()
            if self._leases.pop(cur, None) is not None:
                todo.extend(k for k, c in self._leases.items() if c.parent_lease_id == cur)
        return True

    def get_active_leases(self, agent_id):
        now = time.time()
        return [l for l in self._leases.values() if l.granted_to == agent_id and l.is_valid(now)]
