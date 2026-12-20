"""End-to-end: the A2A gateway and the MCP server against a REAL EVL (real PUR,
real signed EAL, real Ed25519 consent verification). No stub validators."""
import json

import pytest
from _bridge_loader import load
from conftest import TestKeys, iso_in, make_token

from ocp.ethics import EAL, EVL, PUR, ConsentManager

a2a = load("ocp_a2a_gateway", "bridge/a2a/ocp_a2a_gateway.py")
mcp = load("ocp_mcp_server", "bridge/mcp/ocp_mcp_server.py")

GW_CFG = {"url": "https://gw.example.org/a2a", "name": "it-gw",
          "gateway_did": "did:ocp:testnet:gw-integration"}
GW_DID = GW_CFG["gateway_did"]
MCP_SENDER = "did:ocp:testnet:mcp-sender"
MCP_RECEIVER = "did:ocp:testnet:agent-recv01"


def build_stack(keys, mode=None):
    pur = PUR()
    pur.load_defaults()
    eal = EAL(node_id="did:ocp:testnet:node-it", signer=keys.sign, verifier=keys.verify)
    cm = ConsentManager(verifier=keys.consent_verifier)
    evl = EVL(pur=pur, eal=eal, consent_mgr=cm, mode=mode)
    return evl, eal, cm


def auth(creds):
    return "alice" if creds == "Bearer good" else None


async def handler(task):
    return {"text": "handled:" + task["text"]}


def rpc_task(tags=None, tokens=None, capabilities=None, task_id="t-1", text="share cohort stats"):
    ext = {}
    if tags is not None:
        ext["tags"] = tags
    if tokens is not None:
        ext["consent_tokens"] = tokens
    if capabilities is not None:
        ext["capabilities"] = capabilities
    return {"jsonrpc": "2.0", "id": 1, "method": "tasks/send",
            "params": {"id": task_id,
                       "message": {"role": "user", "parts": [{"type": "text", "text": text}]},
                       "x-ocp": ext}}


def failed_text(resp):
    assert "error" not in resp, resp
    st = resp["result"]["status"]
    assert st["state"] == "failed", resp
    return st["message"]["parts"][0]["text"]


# ------------------------------------------------------------------ A2A

@pytest.mark.asyncio
async def test_a2a_end_to_end_against_real_evl():
    keys = TestKeys()
    evl, eal, _ = build_stack(keys)
    gw = a2a.OCPA2AGateway(evl=evl, eal=eal, config=GW_CFG, authenticator=auth, task_handler=handler)
    mids = {}

    def mid(task_id, resp):
        mids[task_id] = resp["result"]["message_id"]
        return resp

    # 1. non-regulated task passes and reaches the handler
    r = mid("ok-1", await gw.handle_a2a_task(rpc_task(tags=["weather"], task_id="ok-1"), credentials="Bearer good"))
    assert r["result"]["status"]["state"] == "completed"
    assert "handled:" in r["result"]["artifacts"][0]["parts"][0]["text"]

    # 2. healthcare without consent is rejected (never reaches the handler)
    seen = []

    async def spy(task):
        seen.append(task)
        return "x"
    gw2 = a2a.OCPA2AGateway(evl=evl, eal=eal, config=GW_CFG, authenticator=auth, task_handler=spy)
    r = mid("hc-1", await gw2.handle_a2a_task(rpc_task(tags=["healthcare"], task_id="hc-1"), credentials="Bearer good"))
    assert "OCP Ethics rejection: EVL-00" in failed_text(r)
    assert seen == []

    # 3. healthcare with a valid token bound to the gateway (audience) passes
    tok = make_token(keys, scope="healthcare", audience=GW_DID)
    r = mid("hc-2", await gw2.handle_a2a_task(rpc_task(tags=["healthcare"], tokens=[tok], task_id="hc-2"),
                                  credentials="Bearer good"))
    assert r["result"]["status"]["state"] == "completed", r
    assert len(seen) == 1
    md = r["result"]["artifacts"][0]["metadata"]
    assert md["x-ocp-evl-result"]["status"] == "PASS"

    # 3b. token bound to somebody else is rejected (audience binding)
    other = make_token(keys, scope="healthcare", audience="did:ocp:testnet:someone-else", token_id="ct-other")
    r = mid("hc-3", await gw2.handle_a2a_task(rpc_task(tags=["healthcare"], tokens=[other], task_id="hc-3"),
                                  credentials="Bearer good"))
    assert "EVL-00" in failed_text(r)

    # 3c. a token with a forged signature is rejected
    forged = make_token(keys, scope="healthcare", audience=GW_DID, token_id="ct-forged")
    forged["scope"] = "healthcare.genomics"      # content changed after signing
    r = mid("hc-4", await gw2.handle_a2a_task(rpc_task(tags=["healthcare.genomics"], tokens=[forged], task_id="hc-4"),
                                  credentials="Bearer good"))
    assert "EVL-00" in failed_text(r)

    # 3d. expired token
    expired = make_token(keys, scope="healthcare", audience=GW_DID, token_id="ct-old",
                         expires_at=iso_in(minutes=-1))
    r = mid("hc-5", await gw2.handle_a2a_task(rpc_task(tags=["healthcare"], tokens=[expired], task_id="hc-5"),
                                  credentials="Bearer good"))
    assert "EVL-00" in failed_text(r)

    # 4. lethal capability is rejected with EVL-006 even with a healthcare-covering token
    r = mid("lethal-1", await gw2.handle_a2a_task(
        rpc_task(tags=["weather"], capabilities=["cap:custom:drone:lethal_force"], task_id="lethal-1"),
        credentials="Bearer good"))
    assert "EVL-006" in failed_text(r)

    # 5. unauthenticated callers never reach the EVL
    before = eal.length
    r = await gw2.handle_a2a_task(rpc_task(tags=["weather"]), credentials="Bearer bad")
    assert r["error"]["code"] == a2a.UNAUTHENTICATED
    assert eal.length == before

    # 6. rejected outcomes are in the EAL, the chain verifies, signatures check
    entries = [e.to_dict() for e in eal._chain]
    by_id = {e["message_id"]: e for e in entries}
    # message ids are server generated (uuid), never derived from the client task id
    assert len(set(mids.values())) == len(mids) == 7
    assert not any(k in v for k, v in mids.items())
    by_id = {k: by_id[v] for k, v in mids.items()}
    by_id = {"a2a-" + k: e for k, e in by_id.items()}
    assert by_id["a2a-ok-1"]["evl_result"] == "PASS"
    assert by_id["a2a-hc-1"]["evl_result"] == "REJECT" and by_id["a2a-hc-1"]["evl_code"] in ("EVL-003", "EVL-007")
    assert by_id["a2a-hc-2"]["evl_result"] == "PASS"
    assert by_id["a2a-hc-3"]["evl_result"] == "REJECT"
    assert by_id["a2a-hc-4"]["evl_result"] == "REJECT"
    assert by_id["a2a-hc-5"]["evl_result"] == "REJECT"
    assert by_id["a2a-lethal-1"]["evl_result"] == "REJECT"
    assert by_id["a2a-lethal-1"]["evl_code"] == "EVL-006"
    assert all(e["sender"] == "did:a2a:alice" and e["receiver"] == GW_DID for e in entries)
    assert eal.length == len(entries) == 7
    assert await eal.verify_chain() is True


@pytest.mark.asyncio
async def test_a2a_tampering_with_logged_rejection_breaks_chain():
    from ocp.ethics.exceptions import EALIntegrityError
    keys = TestKeys()
    evl, eal, _ = build_stack(keys)
    gw = a2a.OCPA2AGateway(evl=evl, config=GW_CFG, authenticator=auth, task_handler=handler)
    await gw.handle_a2a_task(rpc_task(tags=["weather"], task_id="a"), credentials="Bearer good")
    await gw.handle_a2a_task(rpc_task(tags=["healthcare"], task_id="b"), credentials="Bearer good")
    await gw.handle_a2a_task(rpc_task(tags=["weather"], task_id="c"), credentials="Bearer good")
    assert await eal.verify_chain()
    eal._chain[1].evl_result = "PASS"       # attacker rewrites the rejection
    with pytest.raises(EALIntegrityError):
        await eal.verify_chain()


@pytest.mark.asyncio
async def test_a2a_evl_receives_gateway_did_as_receiver_so_audience_matters():
    keys = TestKeys()
    evl, eal, _ = build_stack(keys)
    gw = a2a.OCPA2AGateway(evl=evl, config={"url": "https://gw.example.org/a2a"},
                           authenticator=auth, task_handler=handler)
    derived = gw.agent_id
    assert derived.startswith("did:ocp:gateway:")
    tok = make_token(keys, scope="healthcare", audience=derived)
    r = await gw.handle_a2a_task(rpc_task(tags=["healthcare"], tokens=[tok]), credentials="Bearer good")
    assert r["result"]["status"]["state"] == "completed"


# ------------------------------------------------------------------ MCP

def mcp_call(name, arguments, rid=1):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


class RecordingNode:
    def __init__(self):
        self.calls = []

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        return {"accepted": True}


def body(resp):
    return json.loads(resp["result"]["content"][0]["text"])


@pytest.mark.asyncio
async def test_mcp_share_knowledge_end_to_end_against_real_evl():
    keys = TestKeys()
    evl, eal, _ = build_stack(keys)
    node = RecordingNode()
    srv = mcp.OCPMCPServer(node_client=node, evl=evl, eal=eal, sender_id=MCP_SENDER)

    # non-regulated domain: passes and is delivered
    resp = await srv.handle_request_async(mcp_call("ocp_share_knowledge", {
        "receiver": MCP_RECEIVER, "domain": "weather", "insight": "rain tomorrow"}))
    out = body(resp)
    assert resp["result"]["isError"] is False
    assert out["delivered"] is True and out["evl_result"]["status"] == "PASS"
    assert len(node.calls) == 1
    ok_id = out["message_id"]

    # healthcare: rejected by the real EVL, nothing delivered
    resp = await srv.handle_request_async(mcp_call("ocp_share_knowledge", {
        "receiver": MCP_RECEIVER, "domain": "healthcare.oncology", "insight": "cohort x responds"}))
    out = body(resp)
    assert resp["result"]["isError"] is True
    assert out["delivered"] is False and out["evl_result"]["status"] == "REJECT"
    assert out["evl_result"]["code"] in ("EVL-003", "EVL-007")
    assert len(node.calls) == 1            # not forwarded
    rej_id = out["message_id"]

    # finance (regulated, not covered by a PUR domain_without_consent default): EVL-007
    resp = await srv.handle_request_async(mcp_call("ocp_share_knowledge", {
        "receiver": MCP_RECEIVER, "domain": "finance.credit", "insight": "score model"}))
    out = body(resp)
    assert out["delivered"] is False and out["evl_result"]["code"] == "EVL-007"
    rej2_id = out["message_id"]

    # both rejections and the pass are in the EAL and the chain verifies
    by_id = {e.message_id: e for e in eal._chain}
    assert by_id[ok_id].evl_result == "PASS"
    assert by_id[rej_id].evl_result == "REJECT" and by_id[rej_id].sender == MCP_SENDER
    assert by_id[rej2_id].evl_code == "EVL-007"
    assert await eal.verify_chain() is True

    status = body(await srv.handle_request_async(mcp_call("ocp_ethics_status", {})))
    assert status["eal_chain_length"] == 3 and status["evl_enabled"] is True


@pytest.mark.asyncio
async def test_mcp_regulated_domain_passes_with_valid_consent_token():
    """consent_tokens / consent_subject are accepted by ocp_share_knowledge and
    reach the real EVL, so a regulated share succeeds with a valid token."""
    keys = TestKeys()
    evl, eal, _ = build_stack(keys)
    node = RecordingNode()
    srv = mcp.OCPMCPServer(node_client=node, evl=evl, sender_id=MCP_SENDER)
    props = mcp.OCPMCPServer.TOOLS[2]["inputSchema"]["properties"]
    assert {"consent_tokens", "consent_subject", "human_approval"} <= set(props)
    base = {"receiver": MCP_RECEIVER, "domain": "healthcare.oncology", "insight": "x"}

    tok = make_token(keys, scope="healthcare", audience=MCP_RECEIVER)
    out = body(await srv.handle_request_async(mcp_call("ocp_share_knowledge", {**base, "consent_tokens": [tok]})))
    assert out["delivered"] is True and out["evl_result"]["status"] == "PASS"
    assert node.calls[-1][2]["metadata"]["ethics"]["consent_tokens"] == [tok]

    # token bound to a different audience is still rejected by the real EVL
    other = make_token(keys, scope="healthcare", audience="did:ocp:testnet:someone-else", token_id="ct-o")
    resp = await srv.handle_request_async(mcp_call("ocp_share_knowledge", {**base, "consent_tokens": [other]}))
    assert resp["result"]["isError"] is True and body(resp)["delivered"] is False

    # without a token: still rejected (fail closed)
    resp = await srv.handle_request_async(mcp_call("ocp_share_knowledge", base))
    assert body(resp)["delivered"] is False


@pytest.mark.asyncio
async def test_mcp_without_sender_or_evl_fails_closed():
    keys = TestKeys()
    evl, _, _ = build_stack(keys)
    args = {"receiver": MCP_RECEIVER, "domain": "weather", "insight": "x"}
    r = await mcp.OCPMCPServer(node_client=RecordingNode(), evl=evl).handle_request_async(
        mcp_call("ocp_share_knowledge", args))
    assert r["result"]["isError"] is True
    r = await mcp.OCPMCPServer(node_client=RecordingNode(), sender_id=MCP_SENDER).handle_request_async(
        mcp_call("ocp_share_knowledge", args))
    assert r["result"]["isError"] is True


@pytest.mark.asyncio
async def test_a2a_replayed_client_task_id_gets_fresh_message_ids():
    keys = TestKeys()
    evl, eal, _ = build_stack(keys)
    gw = a2a.OCPA2AGateway(evl=evl, config=GW_CFG, authenticator=auth, task_handler=handler)
    ids = set()
    for _ in range(3):
        r = await gw.handle_a2a_task(rpc_task(tags=["weather"], task_id="same"), credentials="Bearer good")
        assert r["result"]["client_task_id"] == "same"
        ids.add(r["result"]["message_id"])
    assert len(ids) == 3
    assert eal.length == 3


@pytest.mark.asyncio
async def test_a2a_physical_domain_fails_closed_known_limitation():
    """KNOWN LIMITATION (docs/KNOWN-LIMITATIONS.md): the gateway generates a fresh
    message_id per request, so an approver cannot sign a message_id that the EVL
    will accept. Physical-actuator tasks therefore fail closed over A2A."""
    keys = TestKeys()
    evl, _, _ = build_stack(keys)
    gw = a2a.OCPA2AGateway(evl=evl, config=GW_CFG, authenticator=auth, task_handler=handler)
    text = "move arm"
    r = await gw.handle_a2a_task(rpc_task(tags=["robotics"], text=text), credentials="Bearer good")
    msg = failed_text(r)
    assert "EVL-008" in msg and "human approval" in msg

    # Even a correct task_hash plus a guessed message_id cannot be accepted.
    task_hash = evl.task_hash({"message_type": "task_request",
                               "payload": {"content": text, "constraints": {}}})
    req = rpc_task(tags=["robotics"], text=text, task_id="t-2")
    req["params"]["x-ocp"]["human_approval"] = {
        "approver_id": "did:ocp:testnet:human", "approved_at": iso_in(seconds=0), "method": "mfa_confirmed",
        "message_id": "a2a-t-2", "task_hash": task_hash, "signature": "00"}
    r = await gw.handle_a2a_task(req, credentials="Bearer good")
    msg = failed_text(r)
    assert "EVL-008" in msg and "different message" in msg
    assert r["result"]["message_id"] != "a2a-t-2"
