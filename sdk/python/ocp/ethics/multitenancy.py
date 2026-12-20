"""Multi-Tenancy — Tenant isolation for SaaS. Enhancement #14."""
from dataclasses import dataclass, field

@dataclass
class Tenant:
    tenant_id:str; name:str; evl_mode:str="standard"; strict_bias:bool=False
    eal_chain_id:str=""; max_agents:int=100; allowed_domains:list=field(default_factory=list)
    def __post_init__(self):
        if not isinstance(self.tenant_id, str) or not self.tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string")
        if isinstance(self.max_agents, bool) or not isinstance(self.max_agents, int) or self.max_agents < 0:
            raise ValueError("max_agents must be a non-negative integer")
        if not self.eal_chain_id: self.eal_chain_id=f"eal-{self.tenant_id}"

class TenantManager:
    def __init__(self): self._tenants={}; self._map={}
    def create_tenant(self, tid, name, **kw):
        if tid in self._tenants:
            raise ValueError(f"Tenant {tid} already exists")
        t=Tenant(tid,name,**kw); self._tenants[tid]=t; return t
    def assign_agent(self, agent_id, tenant_id, domain=None, allow_reassign=False):
        """Map an agent to a tenant.

        - Unknown tenant -> ValueError.
        - Moving an already-mapped agent to a different tenant requires
          allow_reassign=True (explicit authorisation) else PermissionError.
        - Tenant.max_agents is enforced; Tenant.allowed_domains is enforced
          (a tenant with allowed_domains requires a matching `domain`).
        """
        if tenant_id not in self._tenants: raise ValueError(f"No tenant {tenant_id}")
        if not isinstance(agent_id, str) or not agent_id:
            raise ValueError("agent_id must be a non-empty string")
        t=self._tenants[tenant_id]
        current=self._map.get(agent_id)
        if current is not None and current!=tenant_id and not allow_reassign:
            raise PermissionError(f"Agent {agent_id} already assigned to {current}; reassignment not authorized")
        if t.allowed_domains and (domain is None or domain not in t.allowed_domains):
            raise PermissionError(f"Domain {domain!r} not allowed for tenant {tenant_id}")
        if current!=tenant_id:
            members=sum(1 for v in self._map.values() if v==tenant_id)
            if members>=t.max_agents:
                raise ValueError(f"Tenant {tenant_id} is at max_agents ({t.max_agents})")
        self._map[agent_id]=tenant_id
    def get_tenant(self, agent_id):
        tid=self._map.get(agent_id); return self._tenants.get(tid)
    def check_cross_tenant(self, sender, receiver):
        s=self._map.get(sender); r=self._map.get(receiver)
        if s is None or r is None:
            return False,f"Cross-tenant check failed closed: unmapped agent ({sender if s is None else receiver})"
        if s!=r: return False,f"Cross-tenant blocked: {s}->{r}"
        return True,None
