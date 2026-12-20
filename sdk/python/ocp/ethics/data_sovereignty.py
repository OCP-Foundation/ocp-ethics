"""
Data Sovereignty and Geographic Routing Constraints.
Ref: Integration Spec INT-036, Ethics Bible §19

Enforces jurisdiction-based routing restrictions. Fails closed: if the sender
has constraints and the receiver's jurisdiction is unknown, routing is denied.
"""
from __future__ import annotations


def _norm(j) -> str:
    return str(j).strip().upper()


class DataSovereigntyEnforcer:
    """
    Enforces geographic routing constraints for data sovereignty.

    Usage:
        enforcer = DataSovereigntyEnforcer()
        allowed = enforcer.check_routing("did:ocp:mainnet:agent-a", "did:ocp:mainnet:agent-b")
    """

    def __init__(self):
        self._agent_constraints: dict[str, list[str]] = {}
        self._agent_jurisdictions: dict[str, str] = {}

    def register_agent(self, agent_id: str, jurisdiction: str,
                       constraints: list[str] = None):
        """Register an agent's jurisdiction and routing constraints.

        Re-registering replaces earlier constraints (omitting them clears them).
        """
        if isinstance(constraints, str):
            constraints = [constraints]
        self._agent_jurisdictions[agent_id] = _norm(jurisdiction) if jurisdiction else ""
        if constraints:
            self._agent_constraints[agent_id] = [_norm(c) for c in constraints]
        else:
            self._agent_constraints.pop(agent_id, None)

    def check_routing(self, sender_id: str, receiver_id: str) -> tuple[bool, str | None]:
        """Check if routing between two agents is permitted by sovereignty constraints."""
        sender_constraints = self._agent_constraints.get(sender_id, [])
        receiver_jurisdiction = self._agent_jurisdictions.get(receiver_id)

        if not sender_constraints:
            return True, None

        if not receiver_jurisdiction:
            return False, (
                f"Data sovereignty violation: sender {sender_id} restricts to "
                f"{sender_constraints}, receiver {receiver_id} jurisdiction unknown (denied)"
            )

        if receiver_jurisdiction not in sender_constraints:
            return False, (
                f"Data sovereignty violation: sender {sender_id} restricts to "
                f"{sender_constraints}, receiver {receiver_id} is in {receiver_jurisdiction}"
            )

        return True, None

    def get_allowed_jurisdictions(self, agent_id: str) -> list[str]:
        return list(self._agent_constraints.get(agent_id, []))
