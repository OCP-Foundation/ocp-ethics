"""Security regression tests: authorization, multitenancy, sanctions, data_sovereignty, cascade,
transport_http, decommission, selective_disclosure."""
import asyncio
import time

import pytest

from ocp.ethics.authorization import AuthorizationManager, Role, capability_covers
from ocp.ethics.multitenancy import TenantManager
from ocp.ethics.sanctions import SanctionsScreener, normalize_name
from ocp.ethics.data_sovereignty import DataSovereigntyEnforcer
from ocp.ethics.cascade import CascadeCircuitBreaker, content_key
from ocp.ethics.transport_http import HTTPRequest, StreamableHTTPTransport
from ocp.ethics.decommission import DecommissionManager, DecommissionPlan
from ocp.ethics.selective_disclosure import DisclosurePolicy, SelectiveDisclosureEngine


# ---------------- authorization ----------------

class TestAuthorization:
    def mgr(self):
        return AuthorizationManager(root_authorities=["root"])

    def test_arbitrary_granter_rejected(self):
        with pytest.raises(PermissionError):
            self.mgr().grant_lease("share:x", "agent-a", "nobody")

    def test_non_delegatable_lease_cannot_be_delegated(self):
        m = self.mgr()
        m.grant_lease("share:x", "a", "root", delegatable=False)
        with pytest.raises(PermissionError):
            m.grant_lease("share:x", "b", "a")

    def test_delegation_chain_and_expiry_cap(self):
        m = self.mgr()
        parent = m.grant_lease("share:x", "a", "root", duration_days=1, delegatable=True)
        child = m.grant_lease("share:x", "b", "a", duration_days=365)
        assert child.valid_until <= parent.valid_until
        assert child.parent_lease_id == parent.lease_id
        assert m.check_permission("b", "share:x")[0]

    def test_delegation_must_cover_capability(self):
        m = self.mgr()
        m.grant_lease("share:x", "a", "root", delegatable=True)
        with pytest.raises(PermissionError):
            m.grant_lease("share:y", "b", "a")

    def test_cannot_escalate_role(self):
        m = self.mgr()
        m.grant_lease("share:x", "a", "root", role="contributor", delegatable=True)
        with pytest.raises(PermissionError):
            m.grant_lease("share:x", "b", "a", role="administrator")
        m.grant_lease("share:x", "b", "a", role="viewer")

    def test_expired_parent_blocks_delegation(self):
        m = self.mgr()
        p = m.grant_lease("share:x", "a", "root", delegatable=True)
        p.valid_until = time.time() - 1
        with pytest.raises(PermissionError):
            m.grant_lease("share:x", "b", "a")

    def test_no_kwargs_override_of_validity_or_role(self):
        m = self.mgr()
        with pytest.raises(TypeError):
            m.grant_lease("c", "a", "root", valid_until=9e12)
        with pytest.raises(TypeError):
            m.grant_lease("c", "a", "root", valid_from=1)
        with pytest.raises(ValueError):
            m.grant_lease("c", "a", "root", role="superuser")

    def test_duration_validation(self):
        m = self.mgr()
        for bad in (0, -1, float("inf"), float("nan"), "x"):
            with pytest.raises(ValueError):
                m.grant_lease("c", "a", "root", duration_days=bad)

    def test_role_enforcement(self):
        m = self.mgr()
        m.grant_lease("share:x", "a", "root", role="viewer")
        assert m.check_permission("a", "share:x")[0]
        assert m.check_permission("a", "share:x", required_role="viewer")[0]
        assert not m.check_permission("a", "share:x", required_role=Role.CONTRIBUTOR)[0]
        assert not m.check_permission("a", "share:x", required_role="administrator")[0]

    def test_wildcards(self):
        assert capability_covers("share:*", "share:finance")
        assert capability_covers("share:*", "share:finance:eu")
        assert not capability_covers("share:*", "share")
        assert not capability_covers("share:*", "sharex:finance")
        assert not capability_covers("share:finance", "share:*")
        assert not capability_covers("", "x")
        assert not capability_covers("sh*re:x", "share:x")

    def test_wildcard_lease_and_global_wildcard_is_root_only(self):
        m = self.mgr()
        m.grant_lease("share:*", "a", "root", delegatable=True)
        assert m.check_permission("a", "share:finance")[0]
        assert not m.check_permission("a", "bond:form")[0]
        with pytest.raises(PermissionError):
            m.grant_lease("*", "b", "a")
        m.grant_lease("*", "c", "root")
        assert m.check_permission("c", "anything")[0]

    def test_child_cannot_widen_wildcard(self):
        m = self.mgr()
        m.grant_lease("share:finance", "a", "root", delegatable=True)
        with pytest.raises(PermissionError):
            m.grant_lease("share:*", "b", "a")

    def test_revoke_requires_authority(self):
        m = self.mgr()
        lease = m.grant_lease("share:x", "a", "root")
        with pytest.raises(PermissionError):
            m.revoke_lease(lease.lease_id, "random-agent")
        with pytest.raises(PermissionError):
            m.revoke_lease(lease.lease_id, "a")  # holder cannot revoke their own grant
        assert m.revoke_lease(lease.lease_id, "root")
        assert not m.check_permission("a", "share:x")[0]
        assert m.revoke_lease("missing", "root") is False

    def test_revoke_cascades_to_children(self):
        m = self.mgr()
        p = m.grant_lease("share:x", "a", "root", delegatable=True)
        m.grant_lease("share:x", "b", "a")
        m.revoke_lease(p.lease_id, "root")
        assert not m.check_permission("b", "share:x")[0]

    def test_admin_with_delegatable_lease_can_revoke(self):
        m = self.mgr()
        m.grant_lease("share:*", "boss", "root", role="administrator", delegatable=True)
        lease = m.grant_lease("share:x", "a", "root")
        assert m.revoke_lease(lease.lease_id, "boss")

    def test_purge_expired(self):
        m = self.mgr()
        l = m.grant_lease("c", "a", "root")
        l.valid_until = time.time() - 5
        assert m.purge_expired() == 1
        assert m.get_active_leases("a") == []

    def test_unique_ids(self):
        m = self.mgr()
        ids = {m.grant_lease("c", "a", "root").lease_id for _ in range(200)}
        assert len(ids) == 200

    def test_empty_args_rejected(self):
        with pytest.raises(ValueError):
            self.mgr().grant_lease("", "a", "root")


# ---------------- multitenancy ----------------

class TestTenancy:
    def test_unmapped_sender_or_receiver_denied(self):
        tm = TenantManager()
        tm.create_tenant("t1", "A")
        tm.assign_agent("a1", "t1")
        assert not tm.check_cross_tenant("a1", "ghost")[0]
        assert not tm.check_cross_tenant("ghost", "a1")[0]
        assert not tm.check_cross_tenant("ghost", "ghost2")[0]

    def test_same_tenant_allowed_cross_denied(self):
        tm = TenantManager()
        tm.create_tenant("t1", "A"); tm.create_tenant("t2", "B")
        tm.assign_agent("a1", "t1"); tm.assign_agent("a2", "t1"); tm.assign_agent("b1", "t2")
        assert tm.check_cross_tenant("a1", "a2") == (True, None)
        assert not tm.check_cross_tenant("a1", "b1")[0]

    def test_duplicate_tenant_rejected_and_original_kept(self):
        tm = TenantManager()
        t = tm.create_tenant("t1", "A", max_agents=3)
        with pytest.raises(ValueError):
            tm.create_tenant("t1", "Evil", max_agents=999)
        tm.assign_agent("a1", "t1")
        assert tm.get_tenant("a1") is t and t.name == "A"

    def test_reassignment_requires_explicit_authorization(self):
        tm = TenantManager()
        tm.create_tenant("t1", "A"); tm.create_tenant("t2", "B")
        tm.assign_agent("a1", "t1")
        with pytest.raises(PermissionError):
            tm.assign_agent("a1", "t2")
        assert tm.get_tenant("a1").tenant_id == "t1"
        tm.assign_agent("a1", "t2", allow_reassign=True)
        assert tm.get_tenant("a1").tenant_id == "t2"

    def test_reassign_to_same_tenant_is_idempotent(self):
        tm = TenantManager()
        tm.create_tenant("t1", "A", max_agents=1)
        tm.assign_agent("a1", "t1")
        tm.assign_agent("a1", "t1")
        assert tm.get_tenant("a1").tenant_id == "t1"
        assert sum(1 for v in tm._map.values() if v == "t1") == 1

    def test_max_agents_enforced(self):
        tm = TenantManager()
        tm.create_tenant("t1", "A", max_agents=2)
        tm.assign_agent("a1", "t1"); tm.assign_agent("a2", "t1")
        with pytest.raises(ValueError):
            tm.assign_agent("a3", "t1")

    def test_allowed_domains_enforced(self):
        tm = TenantManager()
        tm.create_tenant("t1", "A", allowed_domains=["finance"])
        with pytest.raises(PermissionError):
            tm.assign_agent("a1", "t1", domain="health")
        with pytest.raises(PermissionError):
            tm.assign_agent("a1", "t1")  # domain omitted: fail closed
        tm.assign_agent("a1", "t1", domain="finance")

    def test_unknown_tenant_and_bad_params(self):
        tm = TenantManager()
        with pytest.raises(ValueError):
            tm.assign_agent("a", "nope")
        with pytest.raises(ValueError):
            tm.create_tenant("", "x")
        with pytest.raises(ValueError):
            tm.create_tenant("t", "x", max_agents=-1)


# ---------------- sanctions ----------------

def run(coro):
    return asyncio.run(coro)


class FakeProvider:
    lists = ["OFAC_SDN", "EU_CONSOLIDATED", "UN_SECURITY_COUNCIL"]

    def __init__(self, hits=()):
        self.hits = set(hits)
        self.calls = 0

    async def check(self, org, jurisdiction):
        self.calls += 1
        return ["OFAC_SDN"] if normalize_name(org) in self.hits else []


class TestSanctions:
    @pytest.mark.parametrize("variant", [
        "Acme Corp", "ACME CORP.", "acme corporation", "  Acme   Corp, Inc. ", "The Acme Corp",
        "Acme-Corp LLC", "ＡＣＭＥ Ｃorp",           # fullwidth (NFKC)
        "Acme​ Corp",                          # zero-width space
        "Acmé Corp",                                # diacritics
    ])
    def test_blocklist_matches_name_variants(self, variant):
        s = SanctionsScreener()
        s.add_to_blocklist("Acme Corp")
        r = run(s.screen(variant))
        assert not r.cleared and "LOCAL_BLOCKLIST" in r.matches

    def test_normalize_name(self):
        assert normalize_name("The Foo-Bar, Ltd.") == "foo bar"
        assert normalize_name("Foo Bar GmbH") == normalize_name("FOO BAR")
        assert normalize_name("Inc") == "inc"  # never normalises to empty
        with pytest.raises(TypeError):
            normalize_name(None)

    def test_different_names_not_matched(self):
        s = SanctionsScreener(require_full_coverage=False)  # explicit opt-in: only the local list is consulted
        s.add_to_blocklist("Acme Corp")
        assert run(s.screen("Acme Industries")).cleared

    def test_cache_invalidated_on_blocklist_change(self):
        s = SanctionsScreener(require_full_coverage=False)
        assert run(s.screen("Bad Actor")).cleared          # cached as cleared
        s.add_to_blocklist("Bad Actor")
        assert not run(s.screen("Bad Actor")).cleared      # must not serve stale clearance
        s.remove_from_blocklist("Bad Actor")
        assert run(s.screen("Bad Actor")).cleared

    def test_cache_key_normalised(self):
        p = FakeProvider()
        s = SanctionsScreener(list_provider=p)
        run(s.screen("Acme Corp", "us")); run(s.screen("ACME CORP.", "US"))
        assert p.calls == 1

    def test_lists_checked_only_reports_actual_lists(self):
        r = run(SanctionsScreener().screen("Clean Co"))
        assert r.lists_checked == ["LOCAL_BLOCKLIST"]
        assert set(r.unchecked_lists) == set(SanctionsScreener.LISTS)
        assert r.complete is False

    def test_with_provider_reports_declared_lists(self):
        r = run(SanctionsScreener(list_provider=FakeProvider()).screen("Clean Co"))
        assert r.complete and r.cleared and r.unchecked_lists == []
        assert set(SanctionsScreener.LISTS) <= set(r.lists_checked)

    def test_provider_without_declared_lists_is_not_complete(self):
        class Opaque:
            async def check(self, o, j):
                return []
        r = run(SanctionsScreener(list_provider=Opaque()).screen("Clean Co"))
        assert "EXTERNAL_PROVIDER" in r.lists_checked and not r.complete

    def test_strict_mode_not_cleared_without_coverage(self):
        r = run(SanctionsScreener(require_full_coverage=True).screen("Clean Co"))
        assert r.cleared is False
        r = run(SanctionsScreener(list_provider=FakeProvider(), require_full_coverage=True).screen("Clean Co"))
        assert r.cleared is True

    def test_provider_match_blocks(self):
        r = run(SanctionsScreener(list_provider=FakeProvider(hits=["evil"])).screen("Evil Inc"))
        assert not r.cleared and r.matches == ["OFAC_SDN"]

    def test_provider_error_fails_closed_and_is_not_cached(self):
        class Broken:
            async def check(self, o, j):
                raise ConnectionError("down")
        s = SanctionsScreener(list_provider=Broken())
        r = run(s.screen("Clean Co"))
        assert not r.cleared and r.errors
        assert not s._cache

    def test_empty_name_rejected(self):
        with pytest.raises(ValueError):
            run(SanctionsScreener().screen("  ...  "))


# ---------------- data sovereignty ----------------

class TestSovereignty:
    def test_unknown_receiver_jurisdiction_denied(self):
        e = DataSovereigntyEnforcer()
        e.register_agent("a", "EU", constraints=["EU"])
        ok, reason = e.check_routing("a", "unregistered")
        assert not ok and "unknown" in reason

    def test_receiver_registered_without_jurisdiction_denied(self):
        e = DataSovereigntyEnforcer()
        e.register_agent("a", "EU", constraints=["EU"])
        e.register_agent("b", "")
        assert not e.check_routing("a", "b")[0]

    def test_allowed_and_blocked(self):
        e = DataSovereigntyEnforcer()
        e.register_agent("a", "EU", constraints=["EU", "CH"])
        e.register_agent("b", "ch"); e.register_agent("c", "US")
        assert e.check_routing("a", "b") == (True, None)
        assert not e.check_routing("a", "c")[0]

    def test_no_constraints_allows_unknown(self):
        e = DataSovereigntyEnforcer()
        e.register_agent("a", "EU")
        assert e.check_routing("a", "anything")[0]

    def test_reregister_clears_constraints_and_string_constraint(self):
        e = DataSovereigntyEnforcer()
        e.register_agent("a", "EU", constraints="EU")
        assert e.get_allowed_jurisdictions("a") == ["EU"]
        e.register_agent("a", "EU")
        assert e.get_allowed_jurisdictions("a") == []


# ---------------- cascade ----------------

class Clock:
    def __init__(self): self.t = 1_000_000.0
    def __call__(self): return self.t


class TestCascade:
    def make(self, clock=None, threshold=3, window_h=1, pause_m=10):
        return CascadeCircuitBreaker(threshold_agents=threshold, window_hours=window_h,
                                     pause_minutes=pause_m, clock=clock or Clock())

    def test_triggers_and_blocks(self):
        b = self.make()
        for i in range(3):
            b.record_propagation("m", f"a{i}")
        assert run(b.check("m")) is True
        assert run(b.check("m")) is True

    def test_below_threshold_not_blocked_same_agent_dedup(self):
        b = self.make()
        for _ in range(10):
            b.record_propagation("m", "same-agent")
        assert run(b.check("m")) is False

    def test_clear_pause_resets_list_no_retrigger(self):
        b = self.make()
        for i in range(3):
            b.record_propagation("m", f"a{i}")
        assert run(b.check("m"))
        b.clear_pause("m", "originator")
        assert run(b.check("m")) is False
        assert run(b.check("m")) is False          # stale propagations must not re-trigger
        assert "m" not in b._propagations

    def test_clear_then_new_burst_triggers_again(self):
        b = self.make()
        for i in range(3):
            b.record_propagation("m", f"a{i}")
        run(b.check("m")); b.clear_pause("m", "o"); run(b.check("m"))
        for i in range(3):
            b.record_propagation("m", f"n{i}")
        assert run(b.check("m")) is True

    def test_expiry_does_not_retrigger_from_stale_list(self):
        c = Clock(); b = self.make(c, pause_m=10, window_h=24)
        for i in range(3):
            b.record_propagation("m", f"a{i}")
        assert run(b.check("m"))
        c.t += 11 * 60
        assert run(b.check("m")) is False
        assert run(b.check("m")) is False

    def test_window_pruning_on_check(self):
        c = Clock(); b = self.make(c, window_h=1)
        for i in range(2):
            b.record_propagation("m", f"a{i}")
        c.t += 3601
        b.record_propagation("m", "a-new")      # only one fresh agent in window
        assert run(b.check("m")) is False
        c.t += 3601
        assert run(b.check("m")) is False
        assert "m" not in b._propagations       # pruned by check

    def test_content_hash_defeats_message_id_rotation(self):
        b = self.make()
        key = content_key("the same payload")
        for i in range(3):
            b.record_propagation(f"fresh-id-{i}", f"a{i}", content_hash=key)
        assert run(b.check("fresh-id-99", content_hash=key)) is True
        assert run(b.check("fresh-id-99")) is False   # without the hash, id alone is clean
        assert content_key("the same payload") == content_key(b"the same payload")

    def test_stale_ids_evicted(self):
        c = Clock(); b = self.make(c, window_h=1)
        b.MAX_TRACKED_KEYS = 5
        for i in range(5):
            b.record_propagation(f"old{i}", "a")
        c.t += 7200
        b.record_propagation("new", "a")
        assert set(b._propagations) == {"new"}

    def test_hard_cap_on_tracked_keys(self):
        b = self.make(window_h=24)
        b.MAX_TRACKED_KEYS = 10
        for i in range(50):
            b.record_propagation(f"m{i}", "a")
        assert len(b._propagations) <= 10

    def test_active_cascades_and_clear_validation(self):
        c = Clock(); b = self.make(c)
        for i in range(3):
            b.record_propagation("m", f"a{i}")
        run(b.check("m"))
        assert len(b.get_active_cascades()) == 1
        with pytest.raises(ValueError):
            b.clear_pause("m", "")
        b.clear_pause("m", "me")
        assert b.get_active_cascades() == []
        b.clear_pause("never-paused", "me")  # no-op, no error

    def test_default_constructor_compatible(self):
        b = CascadeCircuitBreaker()
        b.record_propagation("m", "a")
        assert run(b.check("m")) is False


# ---------------- transport_http ----------------

class TestTransport:
    def test_crlf_in_tenant_rejected(self):
        t = StreamableHTTPTransport()
        req = t.build_request("send_message", {})
        for bad in ("t1\r\nX-Evil: 1", "t1\n", "t 1", "", "a" * 200):
            if bad == "":
                assert "X-OCP-Tenant-ID" not in t.build_gateway_headers(req, tenant_id=bad)
                continue
            with pytest.raises(ValueError):
                t.build_gateway_headers(req, tenant_id=bad)

    def test_crlf_in_auth_token_rejected(self):
        t = StreamableHTTPTransport()
        for bad in ("tok\r\nX-Evil: 1", "tok\nx", "to ken", "tok\x00"):
            with pytest.raises(ValueError):
                t.build_request("send_message", {}, auth_token=bad)
        assert t.build_request("send_message", {}, auth_token="abc.DEF-123_~+/=").headers["Authorization"].startswith("Bearer ")

    def test_trailing_newline_token_rejected(self):
        t = StreamableHTTPTransport()
        for bad in ("abc\n", "abc\r", "abc\n\n", "\nabc", "abc\x7f"):
            with pytest.raises(ValueError):
                t.build_request("send_message", {}, auth_token=bad)
        assert t.build_request("send_message", {}, auth_token="abc").headers["Authorization"] == "Bearer abc"

    def test_trailing_newline_header_name_and_tenant_rejected(self):
        t = StreamableHTTPTransport()
        with pytest.raises(ValueError):
            HTTPRequest(headers={"X-Name\n": "v"})
        req = t.build_request("send_message", {})
        with pytest.raises(ValueError):
            t.build_gateway_headers(req, tenant_id="t1\n")

    def test_control_chars_check_runs_in_build_request(self):
        import ocp.ethics.transport_http as th
        # even if the token regex were loosened, build_request itself rejects control characters
        orig = th._TOKEN
        th._TOKEN = __import__("re").compile(r".*", __import__("re").S)
        try:
            with pytest.raises(ValueError):
                StreamableHTTPTransport().build_request("send_message", {}, auth_token="abc\n")
        finally:
            th._TOKEN = orig

    def test_control_chars_in_headers_rejected(self):
        with pytest.raises(ValueError):
            HTTPRequest(headers={"X-A": "ok\r\nInjected: 1"})
        with pytest.raises(ValueError):
            HTTPRequest(headers={"Bad Name": "v"})

    def test_https_required_except_localhost(self):
        StreamableHTTPTransport("https://gw.example.com")
        StreamableHTTPTransport("http://localhost:8420")
        StreamableHTTPTransport("http://127.0.0.1:8420")
        for bad in ("http://gw.example.com", "ftp://x", "gw.example.com", "https://", "https://user:pw@gw.example.com",
                    "http://localhost.evil.com"):
            with pytest.raises(ValueError):
                StreamableHTTPTransport(bad)

    def test_unknown_endpoint_rejected(self):
        t = StreamableHTTPTransport()
        with pytest.raises(ValueError):
            t.build_request("../../etc/passwd")
        with pytest.raises(ValueError):
            t.build_request("http://evil.example/steal")
        assert t.build_request("send_message").path == "/ocp/v1/messages"
        assert t.build_request("/ocp/v1/bonds").path == "/ocp/v1/bonds"

    def test_caller_headers_not_mutated(self):
        mine = {"X-Custom": "1"}
        req = HTTPRequest(headers=mine)
        assert mine == {"X-Custom": "1"}
        assert "Content-Type" in req.headers
        t = StreamableHTTPTransport()
        hdrs = t.build_gateway_headers(req, tenant_id="tenant-1")
        assert "X-OCP-Tenant-ID" not in req.headers and hdrs["X-OCP-Tenant-ID"] == "tenant-1"

    def test_spoofed_tenant_header_stripped(self):
        t = StreamableHTTPTransport()
        req = HTTPRequest(headers={"x-ocp-tenant-id": "victim"})
        assert "victim" not in t.build_gateway_headers(req).values()
        assert t.build_gateway_headers(req, tenant_id="mine")["X-OCP-Tenant-ID"] == "mine"


# ---------------- decommission ----------------

class FakeAgent:
    agent_id = "did:ocp:test:a"

    def __init__(self, fail_for=()):
        self.sent = []
        self.fail_for = set(fail_for)

    async def send_message(self, receiver, message_type, payload):
        if receiver in self.fail_for:
            raise ConnectionError("unreachable")
        self.sent.append((receiver, message_type))


class FakeRegistry:
    def __init__(self, revoke_result=True, revoke_raises=False, peers=("p1", "p2")):
        self.revoked = []
        self.revoke_result = revoke_result
        self.revoke_raises = revoke_raises
        self.peers = peers

    async def get_bonded_peers(self, agent_id):
        return [{"agent_id": p} for p in self.peers]

    async def revoke_did(self, agent_id):
        if self.revoke_raises:
            raise RuntimeError("registry down")
        self.revoked.append(agent_id)
        return self.revoke_result


class FakeEAL:
    def __init__(self, fail=False):
        self.archived = False
        self.fail = fail

    async def archive(self):
        if self.fail:
            raise OSError("disk")
        self.archived = True


class TestDecommission:
    def run_exec(self, agent, registry, eal):
        async def go():
            m = DecommissionManager(agent=agent, registry=registry, eal=eal)
            plan = await m.initiate()
            return await m.execute(plan)
        return run(go())

    def test_full_success(self):
        reg = FakeRegistry()
        plan = self.run_exec(FakeAgent(), reg, FakeEAL())
        assert plan.did_revoked and plan.bonds_revoked and plan.eal_archived
        assert plan.status == "completed" and plan.succeeded and not plan.errors
        assert reg.revoked == ["did:ocp:test:a"]

    def test_did_not_revoked_without_registry_client(self):
        plan = self.run_exec(FakeAgent(), None, FakeEAL())
        assert plan.did_revoked is False and plan.status != "completed"
        assert any("revoke_did" in e for e in plan.errors)

    def test_registry_failure_leaves_did_unrevoked(self):
        plan = self.run_exec(FakeAgent(), FakeRegistry(revoke_raises=True), FakeEAL())
        assert plan.did_revoked is False and plan.status == "partial"
        assert plan.bonds_revoked and plan.eal_archived

    def test_registry_refusal_leaves_did_unrevoked(self):
        plan = self.run_exec(FakeAgent(), FakeRegistry(revoke_result=False), FakeEAL())
        assert plan.did_revoked is False

    def test_failed_bond_revocation_blocks_did_revocation(self):
        reg = FakeRegistry()
        plan = self.run_exec(FakeAgent(fail_for=["p2"]), reg, FakeEAL())
        assert plan.failed_peers == ["p2"] and plan.bonds_revoked is False
        assert plan.did_revoked is False and reg.revoked == []   # irreversible step skipped
        assert plan.status == "partial"

    def test_eal_failure_blocks_did_revocation(self):
        reg = FakeRegistry()
        plan = self.run_exec(FakeAgent(), reg, FakeEAL(fail=True))
        assert plan.eal_archived is False and plan.did_revoked is False and reg.revoked == []

    def test_total_failure_status(self):
        plan = self.run_exec(FakeAgent(fail_for=["p1", "p2"]), FakeRegistry(), FakeEAL(fail=True))
        assert plan.status == "failed"

    def test_notice_failures_reported(self):
        async def go():
            m = DecommissionManager(agent=FakeAgent(fail_for=["p1"]), registry=FakeRegistry(), eal=FakeEAL())
            plan = await m.initiate()
            await m.send_notices(plan)
            return plan
        plan = run(go())
        assert plan.failed_peers == ["p1"] and plan.errors

    def test_plan_default_not_revoked(self):
        p = DecommissionPlan(agent_id="x")
        assert not p.did_revoked and p.status == "planned"


# ---------------- selective_disclosure ----------------

KNOW = {"conclusions": "positive", "methodology": "secret", "raw_data": [1, 2, 3],
        "confidence": 0.95, "provenance": {"src": "x"}, "extra": "e"}


class TestSelectiveDisclosure:
    eng = SelectiveDisclosureEngine()

    def test_default_policy_redactions(self):
        p = self.eng.disclose(KNOW, DisclosurePolicy())
        assert set(p.disclosed) == {"conclusions", "confidence", "provenance", "extra"}
        assert p.redacted_count == 2

    @pytest.mark.parametrize("flag,field", [
        ("share_conclusions", "conclusions"), ("share_confidence", "confidence"),
        ("share_provenance", "provenance"),
    ])
    def test_flags_honoured(self, flag, field):
        p = self.eng.disclose(KNOW, DisclosurePolicy(**{flag: False}))
        assert field not in p.disclosed

    def test_enable_methodology_and_raw_data(self):
        p = self.eng.disclose(KNOW, DisclosurePolicy(share_methodology=True, share_raw_data=True))
        assert "methodology" in p.disclosed and "raw_data" in p.disclosed and p.redacted_count == 0

    def test_redact_fields_and_policy_name(self):
        p = self.eng.disclose(KNOW, DisclosurePolicy(redact_fields=["extra"], name="strict-v1"))
        assert "extra" not in p.disclosed and p.policy == "strict-v1"
        assert self.eng.disclose(KNOW, DisclosurePolicy()).policy == "custom"

    def test_commitments_are_salted_per_call(self):
        a = self.eng.disclose(KNOW, DisclosurePolicy())
        b = self.eng.disclose(KNOW, DisclosurePolicy())
        assert a.commitment_hash != b.commitment_hash
        assert len(a.commitment_hash) == 64

    def test_redacted_value_not_brute_forceable_from_commitment(self):
        import hashlib
        small = {"vote": "yes", "a": 1}
        p = self.eng.disclose(small, DisclosurePolicy(redact_fields=["vote"]))
        for guess in ("yes", "no"):
            assert hashlib.sha256(str(sorted({"vote": guess, "a": 1}.items())).encode()).hexdigest() != p.commitment_hash
        assert "vote" not in p.salts

    def test_verify_disclosed_fields(self):
        p = self.eng.disclose(KNOW, DisclosurePolicy())
        assert p.leaf_count == len(KNOW)
        for k in p.disclosed:
            assert self.eng.verify_field(p, k)
        assert self.eng.verify_all(p)

    def test_verify_detects_tampered_value(self):
        p = self.eng.disclose(KNOW, DisclosurePolicy())
        p.disclosed["confidence"] = 0.99
        assert not self.eng.verify_field(p, "confidence")
        assert not self.eng.verify_all(p)

    def test_verify_detects_wrong_salt_and_wrong_root_and_missing(self):
        p = self.eng.disclose(KNOW, DisclosurePolicy())
        k = "conclusions"
        good_salt = p.salts[k]
        p.salts[k] = "00" * 16
        assert not self.eng.verify_field(p, k)
        p.salts[k] = good_salt
        p.commitment_hash = "0" * 64
        assert not self.eng.verify_field(p, k)
        assert not self.eng.verify_field(p, "not-disclosed")

    def test_cannot_pass_off_value_under_another_key(self):
        p = self.eng.disclose(KNOW, DisclosurePolicy())
        p.disclosed["extra"], p.disclosed["conclusions"] = p.disclosed["conclusions"], p.disclosed["extra"]
        assert not self.eng.verify_all(p)

    def test_single_and_odd_leaf_counts(self):
        for n in (1, 2, 3, 5, 7, 8):
            know = {f"k{i}": i for i in range(n)}
            p = self.eng.disclose(know, DisclosurePolicy())
            assert self.eng.verify_all(p), n

    def test_input_validation(self):
        with pytest.raises(ValueError):
            self.eng.disclose({}, DisclosurePolicy())
        with pytest.raises(ValueError):
            self.eng.disclose("nope", DisclosurePolicy())
        with pytest.raises(TypeError):
            self.eng.disclose({"k": object()}, DisclosurePolicy())
