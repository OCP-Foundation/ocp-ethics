"""
Agent Decommissioning Protocol.
Ref: OCP Ethics Bible v2.1 §24
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta


@dataclass
class DecommissionPlan:
    agent_id: str
    notice_date: str = ""
    decommission_date: str = ""
    bonded_peers: list[str] | None = None
    eal_archived: bool = False
    did_revoked: bool = False
    bonds_revoked: bool = False
    shares_revoked: bool = False
    failed_peers: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    status: str = "planned"   # planned | completed | partial | failed

    def __post_init__(self):
        if not self.notice_date:
            self.notice_date = datetime.now(timezone.utc).isoformat()
        if not self.decommission_date:
            d = datetime.now(timezone.utc) + timedelta(days=30)
            self.decommission_date = d.isoformat()

    @property
    def succeeded(self) -> bool:
        return self.status == "completed"


class DecommissionManager:
    """
    Manages graceful agent shutdown with 30-day notice.

    ``registry`` is a pluggable client exposing ``get_bonded_peers(agent_id)``
    and ``revoke_did(agent_id)`` (async; the latter must return a truthy value
    or at least not raise and not return False). ``did_revoked`` is set ONLY
    after that call succeeds. DID revocation is irreversible, so it is
    attempted last and only if every earlier step succeeded; otherwise the plan
    ends as "partial" with ``errors`` / ``failed_peers`` describing what is left
    to retry. Completed steps (messages already sent) cannot be rolled back and
    are reported as done.

    Usage:
        mgr = DecommissionManager(agent=my_agent, registry=client)
        plan = await mgr.initiate()
        await mgr.execute(plan)
    """

    def __init__(self, agent=None, registry=None, eal=None):
        self.agent = agent
        self.registry = registry
        self.eal = eal

    async def initiate(self) -> DecommissionPlan:
        """Create decommission plan and send notices."""
        plan = DecommissionPlan(
            agent_id=self.agent.agent_id if self.agent else "",
        )
        # Discover bonded peers
        if self.registry:
            peers = await self.registry.get_bonded_peers(plan.agent_id)
            plan.bonded_peers = [p["agent_id"] for p in peers]
        return plan

    async def send_notices(self, plan: DecommissionPlan):
        """Send decommission_notice to all bonded peers; failures are recorded, not hidden."""
        if self.agent and plan.bonded_peers:
            for peer in plan.bonded_peers:
                try:
                    await self.agent.send_message(
                        receiver=peer,
                        message_type="decommission_notice",
                        payload={"decommission_date": plan.decommission_date}
                    )
                except Exception as e:
                    plan.failed_peers.append(peer)
                    plan.errors.append(f"notice to {peer} failed: {type(e).__name__}")

    async def execute(self, plan: DecommissionPlan):
        """Execute the decommission: revoke bonds, archive EAL, then revoke DID."""
        ok = True
        plan.failed_peers = []
        if self.agent and plan.bonded_peers:
            for peer in plan.bonded_peers:
                try:
                    await self.agent.send_message(
                        receiver=peer, message_type="bond_revoke", payload={}
                    )
                except Exception as e:
                    plan.failed_peers.append(peer)
                    plan.errors.append(f"bond_revoke to {peer} failed: {type(e).__name__}")
            plan.bonds_revoked = not plan.failed_peers
            ok = ok and plan.bonds_revoked
        elif plan.bonded_peers:
            plan.errors.append("bonded peers exist but no agent available to revoke bonds")
            ok = False
        else:
            plan.bonds_revoked = True  # nothing to revoke

        if self.eal:
            try:
                await self.eal.archive()
                plan.eal_archived = True
            except Exception as e:
                plan.errors.append(f"EAL archive failed: {type(e).__name__}")
                ok = False
        else:
            plan.errors.append("no EAL configured; archive not performed")
            ok = False

        # DID revocation: irreversible, so only after everything else succeeded
        revoke = getattr(self.registry, "revoke_did", None) if self.registry else None
        if not ok:
            plan.errors.append("DID revocation skipped: earlier step failed")
        elif revoke is None:
            plan.errors.append("DID revocation skipped: registry has no revoke_did")
            ok = False
        else:
            try:
                result = await revoke(plan.agent_id)
                if result is False:
                    plan.errors.append("registry refused DID revocation")
                    ok = False
                else:
                    plan.did_revoked = True
            except Exception as e:
                plan.errors.append(f"DID revocation failed: {type(e).__name__}")
                ok = False

        if ok and plan.did_revoked:
            plan.status = "completed"
        elif plan.did_revoked or plan.bonds_revoked or plan.eal_archived:
            plan.status = "partial"
        else:
            plan.status = "failed"
        return plan
