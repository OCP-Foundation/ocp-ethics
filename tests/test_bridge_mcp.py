"""Tests for the MCP server bridge."""
import json
import pytest
from _bridge_loader import load

mcp = load("ocp_mcp_server", "bridge/mcp/ocp_mcp_server.py")


class FakeClient:
    def __init__(self):
        self.calls = []

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        return {"ok": True, "path": path}


class StubResult:
    def __init__(self, status):
        self.status = status

    def to_dict(self):
        return {"status": self.status, "reason": "stub"}


class StubEVL:
    def __init__(self, status="PASS"):
        self.status = status
        self.seen = []

    async def validate(self, message):
        self.seen.append(message)
        return StubResult(self.status)


def rpc(method, params=None, rid=1, **kw):
    r = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        r["params"] = params
    r.update(kw)
    return r


def call(name, arguments=None, rid=1):
    p = {"name": name}
    if arguments is not None:
        p["arguments"] = arguments
    return rpc("tools/call", p, rid)


async def run(server, request):
    return await server.handle_request_async(request)


def text(resp):
    return json.loads(resp["result"]["content"][0]["text"])


@pytest.mark.asyncio
async def test_initialize_negotiates_version():
    s = mcp.OCPMCPServer()
    r = await run(s, rpc("initialize", {"protocolVersion": "2024-11-05"}))
    assert r["result"]["protocolVersion"] == "2024-11-05"
    r = await run(s, rpc("initialize", {"protocolVersion": "1999-01-01"}))
    assert r["result"]["protocolVersion"] == mcp.SUPPORTED_PROTOCOL_VERSIONS[0]
    r = await run(s, rpc("initialize", {"protocolVersion": 3}))
    assert r["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_ping_and_list():
    s = mcp.OCPMCPServer()
    assert (await run(s, rpc("ping")))["result"] == {}
    assert len((await run(s, rpc("tools/list")))["result"]["tools"]) == 5


@pytest.mark.asyncio
async def test_notification_gets_no_reply():
    s = mcp.OCPMCPServer()
    assert await run(s, {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert await run(s, {"jsonrpc": "2.0", "method": "unknown/thing"}) is None


@pytest.mark.asyncio
async def test_invalid_request_and_unknown_method_have_id():
    s = mcp.OCPMCPServer()
    r = await run(s, rpc("nope", rid="z"))
    assert r["error"]["code"] == -32601 and r["id"] == "z"
    r = await run(s, "garbage")
    assert r["error"]["code"] == -32600
    r = await run(s, {"id": 4, "method": "ping"})  # missing jsonrpc
    assert r["error"]["code"] == -32600 and r["id"] == 4


@pytest.mark.asyncio
async def test_params_not_object():
    r = await run(mcp.OCPMCPServer(), rpc("tools/call", ["x"], rid=3))
    assert r["error"]["code"] == -32602 and r["id"] == 3


@pytest.mark.asyncio
async def test_unknown_tool_is_jsonrpc_error():
    r = await run(mcp.OCPMCPServer(), call("ocp_nope", {}, rid=8))
    assert r["error"]["code"] == -32602 and r["id"] == 8 and "result" not in r


@pytest.mark.asyncio
@pytest.mark.parametrize("name,args", [
    ("ocp_discover", {}),
    ("ocp_discover", {"domain": 5}),
    ("ocp_discover", {"domain": "x", "min_trust_level": "high"}),
    ("ocp_discover", {"domain": "x", "min_trust_level": True}),
    ("ocp_discover", []),
    ("ocp_bond", {"peer_id": "p", "permissions": "all"}),
    ("ocp_consensus_initiate", {"topic": "t", "participants": [1]}),
    ("ocp_share_knowledge", {"receiver": "r", "domain": "d"}),
])
async def test_invalid_arguments(name, args):
    r = await run(mcp.OCPMCPServer(), call(name, args))
    assert r["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_null_arguments_handled():
    s = mcp.OCPMCPServer()
    r = await run(s, call("ocp_ethics_status", None))
    assert r["result"]["isError"] is False
    r = await run(s, rpc("tools/call", {"name": "ocp_discover", "arguments": None}))
    assert r["error"]["code"] == -32602  # required 'domain' missing, no crash


@pytest.mark.asyncio
async def test_no_fake_success_without_node():
    s = mcp.OCPMCPServer()
    for name, args in [("ocp_discover", {"domain": "d"}),
                       ("ocp_bond", {"peer_id": "p"}),
                       ("ocp_consensus_initiate", {"topic": "t", "participants": ["a"]}),
                       ("ocp_share_knowledge", {"receiver": "r", "domain": "d", "insight": "i"})]:
        r = await run(s, call(name, args))
        assert r["result"]["isError"] is True, name
        body = r["result"]["content"][0]["text"]
        for fake in ("queued", "bond_request_sent", "initiated"):
            assert fake not in body


@pytest.mark.asyncio
async def test_consensus_never_succeeds_even_with_node():
    s = mcp.OCPMCPServer(node_client=FakeClient())
    r = await run(s, call("ocp_consensus_initiate", {"topic": "t", "participants": ["a"]}))
    assert r["result"]["isError"] is True


@pytest.mark.asyncio
async def test_tools_use_node_client():
    c = FakeClient()
    s = mcp.OCPMCPServer(node_client=c)
    r = await run(s, call("ocp_bond", {"peer_id": "did:x"}))
    assert r["result"]["isError"] is False and c.calls[0][1] == "/ocp/v1/bonds"
    r = await run(s, call("ocp_discover", {"domain": "d"}))
    assert c.calls[1][1] == "/ocp/v1/registry/discover" and text(r)["ok"] is True


@pytest.mark.asyncio
async def test_ethics_status_unknown_without_evl_and_real_with():
    s = mcp.OCPMCPServer()
    st = text(await run(s, call("ocp_ethics_status")))
    assert st["evl_enabled"] is False and st["evl_mode"] == "unknown" and st["eal_chain_length"] == "unknown"

    class EAL:
        length = 3
    evl = StubEVL()
    evl.mode = "strict"
    st = text(await run(mcp.OCPMCPServer(evl=evl, eal=EAL()), call("ocp_ethics_status")))
    assert st["evl_enabled"] is True and st["evl_mode"] == "strict" and st["eal_chain_length"] == 3


@pytest.mark.asyncio
async def test_share_knowledge_runs_evl_and_reports_actual_result():
    args = {"receiver": "did:r", "domain": "healthcare.oncology", "insight": "i"}
    # no EVL -> fail closed
    r = await run(mcp.OCPMCPServer(node_client=FakeClient(), sender_id="did:s"), call("ocp_share_knowledge", args))
    assert r["result"]["isError"] is True
    # EVL rejects -> not delivered
    c = FakeClient()
    evl = StubEVL("REJECT")
    r = await run(mcp.OCPMCPServer(node_client=c, evl=evl, sender_id="did:s"), call("ocp_share_knowledge", args))
    body = text(r)
    assert r["result"]["isError"] is True and body["delivered"] is False
    assert body["evl_result"]["status"] == "REJECT" and c.calls == []
    assert evl.seen[0]["metadata"]["tags"] == ["healthcare.oncology", "healthcare"]
    # EVL passes + node -> delivered
    evl = StubEVL("PASS")
    r = await run(mcp.OCPMCPServer(node_client=c, evl=evl, sender_id="did:s"), call("ocp_share_knowledge", args))
    assert r["result"]["isError"] is False and text(r)["delivered"] is True
    assert c.calls[0][1] == "/ocp/v1/messages"
    # EVL passes, no node -> still an error, not 'queued'
    r = await run(mcp.OCPMCPServer(evl=evl, sender_id="did:s"), call("ocp_share_knowledge", args))
    assert r["result"]["isError"] is True and text(r)["delivered"] is False


@pytest.mark.asyncio
async def test_tool_exception_becomes_tool_error():
    class Boom:
        def request(self, *a):
            raise RuntimeError("x")
    r = await run(mcp.OCPMCPServer(node_client=Boom()), call("ocp_bond", {"peer_id": "did:p"}))
    assert r["result"]["isError"] is True


@pytest.mark.asyncio
async def test_batch():
    out = await run(mcp.OCPMCPServer(), [rpc("ping", rid=1), {"jsonrpc": "2.0", "method": "notifications/x"}])
    assert len(out) == 1 and out[0]["id"] == 1


def test_sync_handle_request():
    assert mcp.OCPMCPServer().handle_request(rpc("ping", rid=5))["id"] == 5


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://x", "http://", "gopher://x", "http://u:p@host"])
def test_url_scheme_validation(url):
    with pytest.raises(ValueError):
        mcp.OCPMCPServer(ocp_node_url=url, allowed_hosts=["x", "host", "localhost"])


def test_host_allow_list():
    mcp.OCPMCPServer(ocp_node_url="https://node.example.org:8420", allowed_hosts=["node.example.org"])
    with pytest.raises(ValueError):
        mcp.OCPMCPServer(ocp_node_url="http://169.254.169.254", allowed_hosts=["node.example.org"])
    with pytest.raises(ValueError):
        mcp.OCPMCPServer(ocp_node_url="https://evil.example.org", allowed_hosts=["node.example.org"])
    srv = mcp.OCPMCPServer(ocp_node_url="http://localhost:8420", allowed_hosts=["localhost"])
    assert srv.node_client is not None


@pytest.mark.parametrize("hosts", [None, [], "node.example.org", [""], [1]])
def test_allow_list_is_mandatory_when_url_configured(hosts):
    with pytest.raises(ValueError):
        mcp.OCPMCPServer(ocp_node_url="https://node.example.org", allowed_hosts=hosts)
    with pytest.raises(ValueError):
        mcp.HttpNodeClient("https://node.example.org", allowed_hosts=hosts)


def test_no_url_needs_no_allow_list():
    assert mcp.OCPMCPServer().node_client is None


def test_https_only_except_loopback():
    with pytest.raises(ValueError):
        mcp.OCPMCPServer(ocp_node_url="http://node.example.org", allowed_hosts=["node.example.org"])
    for host in ("127.0.0.1", "localhost"):
        mcp.OCPMCPServer(ocp_node_url=f"http://{host}:1", allowed_hosts=[host])


def test_share_knowledge_schema_exposes_consent_fields():
    props = next(t for t in mcp.OCPMCPServer.TOOLS if t["name"] == "ocp_share_knowledge")["inputSchema"]["properties"]
    assert props["consent_tokens"]["type"] == "array"
    assert props["consent_subject"]["type"] == "string"
    assert props["human_approval"]["type"] == "object"


@pytest.mark.asyncio
async def test_share_knowledge_passes_consent_fields_into_evl_message():
    evl, c = StubEVL(), FakeClient()
    tok = {"token_id": "t1", "signature": "00"}
    approval = {"approver": "did:h", "task_hash": "abc"}
    args = {"receiver": "did:r", "domain": "healthcare.oncology", "insight": "i",
            "consent_tokens": [tok], "consent_subject": "subj-1", "human_approval": approval}
    r = await run(mcp.OCPMCPServer(node_client=c, evl=evl, sender_id="did:s"), call("ocp_share_knowledge", args))
    assert r["result"]["isError"] is False
    ethics = evl.seen[0]["metadata"]["ethics"]
    assert ethics["consent_tokens"] == [tok] and ethics["consent_subject"] == "subj-1"
    assert ethics["human_approval"] == approval
    assert evl.seen[0]["receiver"]["agent_id"] == "did:r"


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [{"consent_tokens": "tok"}, {"consent_tokens": ["x"]},
                                 {"consent_subject": 5}, {"human_approval": "yes"}])
async def test_share_knowledge_validates_consent_field_types(bad):
    args = {"receiver": "did:r", "domain": "d", "insight": "i", **bad}
    r = await run(mcp.OCPMCPServer(node_client=FakeClient(), evl=StubEVL(), sender_id="did:s"),
                  call("ocp_share_knowledge", args))
    assert r["error"]["code"] == mcp.INVALID_PARAMS


# ---------------------------------------------------------------- ocp_bond hardening (model-supplied arguments)

@pytest.mark.asyncio
@pytest.mark.parametrize("peer", ["p", "http://evil", "did:x y", "did:x\nz", "did:" + "a" * 300])
async def test_bond_rejects_bad_peer_ids_without_contacting_the_node(peer):
    c = FakeClient()
    r = await run(mcp.OCPMCPServer(node_client=c), call("ocp_bond", {"peer_id": peer}))
    assert r["result"]["isError"] is True and "invalid_peer_id" in r["result"]["content"][0]["text"]
    assert c.calls == []


@pytest.mark.asyncio
async def test_bond_permissions_are_default_deny_and_allow_listed():
    c = FakeClient()
    s = mcp.OCPMCPServer(node_client=c)
    r = await run(s, call("ocp_bond", {"peer_id": "did:x", "permissions": {"admin": True}}))
    assert r["result"]["isError"] is True and "permission_not_allowed" in r["result"]["content"][0]["text"]
    assert c.calls == []
    s2 = mcp.OCPMCPServer(node_client=c, allowed_bond_permissions=["read"])
    assert (await run(s2, call("ocp_bond", {"peer_id": "did:x", "permissions": {"read": True}})))["result"]["isError"] is False
    r = await run(s2, call("ocp_bond", {"peer_id": "did:x", "permissions": {"read": True, "admin": True}}))
    assert r["result"]["isError"] is True and len(c.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("verdict", [False, None, "yes", "raise"])
async def test_bond_approver_must_return_exactly_true(verdict):
    c = FakeClient()

    def approver(peer, perms):
        if verdict == "raise":
            raise RuntimeError("x")
        return verdict
    r = await run(mcp.OCPMCPServer(node_client=c, bond_approver=approver), call("ocp_bond", {"peer_id": "did:x"}))
    assert r["result"]["isError"] is True and "bond_not_approved" in r["result"]["content"][0]["text"]
    assert c.calls == []


@pytest.mark.asyncio
async def test_bond_approver_true_sync_and_async_sends_the_bond():
    seen = []

    async def approver(peer, perms):
        seen.append((peer, perms))
        return True
    c = FakeClient()
    r = await run(mcp.OCPMCPServer(node_client=c, bond_approver=approver), call("ocp_bond", {"peer_id": "did:x"}))
    assert r["result"]["isError"] is False and seen == [("did:x", {})] and len(c.calls) == 1
    c2 = FakeClient()
    r = await run(mcp.OCPMCPServer(node_client=c2, bond_approver=lambda p, q: True), call("ocp_bond", {"peer_id": "did:x"}))
    assert r["result"]["isError"] is False and len(c2.calls) == 1


def test_node_client_sends_bearer_token_and_never_leaks_it():
    sent = {}

    class Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n): return b"{}"

    class Opener:
        def open(self, req, timeout=None):
            sent.update(dict(req.header_items()))
            return Resp()
    cl = mcp.HttpNodeClient("https://node.example.org", ["node.example.org"], auth_token="s3cret")
    cl._opener = Opener()
    assert cl.request("POST", "/x", {}) == {}
    assert sent["Authorization"] == "Bearer s3cret"
    assert "s3cret" not in repr(vars(mcp.HttpNodeClient("https://node.example.org", ["node.example.org"])))
    for bad in ["", "a\nb", "a\rb", 5]:
        with pytest.raises(ValueError):
            mcp.HttpNodeClient("https://node.example.org", ["node.example.org"], auth_token=bad)
