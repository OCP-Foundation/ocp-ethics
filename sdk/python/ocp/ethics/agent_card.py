"""A2A Agent Card Compatibility — Bidirectional conversion. Enhancement #5.

A2A cards are UNTRUSTED input: ``x-ocp`` claims (risk tier, EVL status) are
self-asserted and are validated/clamped here, and ``a2a_to_ocp`` marks the
result ``claims_verified: False``.
"""
import json
from urllib.parse import urlsplit

from ocp.ethics.constants import RiskTier

_MAX_SKILLS = 1000


def _dict(v):
    return v if isinstance(v, dict) else {}


def _list(v):
    return v if isinstance(v, list) else []


def _safe_url(u) -> str:
    if not isinstance(u, str):
        return ""
    p = urlsplit(u)
    if p.scheme == "https" and p.hostname:
        return u
    if p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1", "::1"):
        return u
    return ""


class AgentCardConverter:
    def ocp_to_a2a(self, rec):
        rec = _dict(rec)
        domains = [d for d in _list(rec.get("domains")) if isinstance(d, str)]
        caps = [c for c in _list(rec.get("capabilities")) if isinstance(c, str)]
        skills = []
        for d in domains:
            for c in caps:
                if len(skills) >= _MAX_SKILLS:
                    break
                skills.append({"id": f"{d}/{c}", "name": f"{d} {c}", "tags": [d, c.split(":")[-1]]})
        endpoints = _list(rec.get("endpoints"))
        url = _safe_url(_dict(endpoints[0]).get("url")) if endpoints else ""
        return {"name": rec.get("display_name", ""), "description": f"OCP agent: {', '.join(domains)}",
                "url": url, "version": "1.0", "skills": skills,
                "capabilities": {"streaming": True, "pushNotifications": True},
                "authentication": {"schemes": ["bearer"]},
                "x-ocp": {"agent_id": rec.get("agent_id"), "risk_tier": rec.get("risk_tier"),
                          "evl_enabled": rec.get("evl_enabled"), "ethics_contact": rec.get("ethics_contact"),
                          "transparency_card_url": rec.get("transparency_card_url")}}

    def a2a_to_ocp(self, card):
        card = _dict(card)
        domains = []; caps = []
        for s in _list(card.get("skills"))[:_MAX_SKILLS]:
            s = _dict(s)
            tags = _list(s.get("tags"))
            if tags and isinstance(tags[0], str) and tags[0] not in domains:
                domains.append(tags[0])
            sid = s.get("id", "")
            if isinstance(sid, str) and "/" in sid:
                caps.append(sid.split("/")[-1])
        x = _dict(card.get("x-ocp"))
        tier = x.get("risk_tier")
        valid_tiers = {t.value for t in RiskTier}
        return {"display_name": card.get("name", "") if isinstance(card.get("name", ""), str) else "",
                "domains": domains, "capabilities": caps,
                # self-asserted values: unknown tier -> 'limited'; EVL only if literally True
                "risk_tier": tier if isinstance(tier, str) and tier in valid_tiers else "limited",
                "evl_enabled": x.get("evl_enabled") is True,
                "claims_verified": False}

    def publish_well_known(self, rec): return json.dumps(self.ocp_to_a2a(rec), indent=2)
