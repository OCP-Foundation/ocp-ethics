"""Tests for the A2A gateway (fail closed, auth, mapping, JSON-RPC correctness)."""
import pytest
from _bridge_loader import load

a2a = load("ocp_a2a_gateway", "bridge/a2a/ocp_a2a_gateway.py")
CFG = {"url": "https://gw.example.org/a2a", "name": "test-gw"}


class StubResult:
    def __init__(self, status, code=None, reason=None):
        self.status, self.code, self.reason = status, code, reason

    def to_dict(self):
        return {"status": self.status}


class StubEVL:
    """Mimics the EVL consent rule: healthcare tag requires consent tokens."""

    def __init__(self):
        self.seen = []

    async def validate(self, message):
        self.seen.append(message)
        tags = message["metadata"]["tags"]
        if "healthcare" in tags and not message["metadata"]["ethics"].get("consent_tokens"):
            return StubResult("REJECT", "EVL-007", "Missing consent token")
        return StubResult("PASS")


class BrokenEVL:
    async def validate(self, message):
        raise RuntimeError("boom")


def auth(creds):
    return "alice" if creds == "Bearer good" else None


def req(params=None, rid=7, method="tasks/send", **kw):
    r = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
    r.update(kw)
    return r


def good_params(**extra):
    p = {"id": "task-1", "message": {"role": "user", "parts": [{"type": "text", "text": "hello"}]}}
    p.update(extra)
    return p


def make(handler=None, evl=None, **kw):
    return a2a.OCPA2AGateway(evl=evl or StubEVL(), config=CFG, authenticator=auth,
                             task_handler=handler, **kw)


async def echo_handler(task):
    return {"text": "echo:" + task["text"]}


def test_no_evl_constructor_raises():
    with pytest.raises(ValueError):
        a2a.OCPA2AGateway(evl=None, config=CFG)


@pytest.mark.asyncio
async def test_unauthenticated_rejected():
    gw = make(echo_handler)
    for creds in (None, "Bearer bad"):
        r = await gw.handle_a2a_task(req(good_params(), rid="x1"), credentials=creds)
        assert r["error"]["code"] == a2a.UNAUTHENTICATED and r["id"] == "x1"


@pytest.mark.asyncio
async def test_no_authenticator_rejects_everything():
    gw = a2a.OCPA2AGateway(evl=StubEVL(), config=CFG, task_handler=echo_handler)
    r = await gw.handle_a2a_task(req(good_params()), credentials="Bearer good")
    assert r["error"]["code"] == a2a.UNAUTHENTICATED


@pytest.mark.asyncio
async def test_sender_from_credential_not_from_field():
    evl = StubEVL()
    gw = make(echo_handler, evl=evl)
    r = await gw.handle_a2a_task(req(good_params(), **{"from": "mallory"}), credentials="Bearer good")
    assert r["result"]["status"]["state"] == "completed"
    assert evl.seen[0]["sender"]["agent_id"] == "did:a2a:alice"


@pytest.mark.asyncio
async def test_handler_dispatched_and_ids_consistent():
    gw = make(echo_handler)
    r = await gw.handle_a2a_task(req(good_params()), credentials="Bearer good")
    assert r["id"] == 7
    res = r["result"]
    assert res["id"] == "task-1" and res["client_task_id"] == "task-1"
    assert res["message_id"].startswith("a2a-") and res["message_id"] != "a2a-task-1"
    assert res["artifacts"][0]["parts"][0]["text"] == "echo:hello"
    assert res["artifacts"][0]["metadata"]["x-ocp-message-id"] == res["message_id"]


@pytest.mark.asyncio
async def test_generated_task_id_same_for_audit_and_response():
    evl = StubEVL()
    gw = make(echo_handler, evl=evl)
    p = {"message": {"parts": [{"type": "text", "text": "hi"}]}}
    r = await gw.handle_a2a_task(req(p), credentials="Bearer good")
    tid = r["result"]["id"]
    assert evl.seen[0]["message_id"] == r["result"]["message_id"]
    assert evl.seen[0]["metadata"]["client_task_id"] == tid


@pytest.mark.asyncio
async def test_no_handler_is_not_implemented_error():
    gw = make(None)
    r = await gw.handle_a2a_task(req(good_params()), credentials="Bearer good")
    assert "result" not in r and r["error"]["code"] == a2a.NOT_IMPLEMENTED and r["id"] == 7


@pytest.mark.asyncio
async def test_healthcare_without_consent_rejected_and_with_consent_passes():
    gw = make(echo_handler)
    p = good_params(metadata={"x-ocp": {"tags": ["healthcare"]}})
    r = await gw.handle_a2a_task(req(p), credentials="Bearer good")
    assert r["id"] == 7 and r["result"]["status"]["state"] == "failed"
    p = good_params(metadata={"x-ocp": {"tags": ["healthcare"], "consent_tokens": ["tok"],
                                         "capabilities": ["cap:x"], "constraints": {"k": 1},
                                         "ethics": {"risk_tier": "high"}}})
    evl = StubEVL()
    gw = make(echo_handler, evl=evl)
    r = await gw.handle_a2a_task(req(p), credentials="Bearer good")
    assert r["result"]["status"]["state"] == "completed"
    m = evl.seen[0]
    assert m["metadata"]["tags"] == ["healthcare"]
    assert m["metadata"]["ethics"] == {"risk_tier": "high", "consent_tokens": ["tok"]}
    assert m["payload"]["constraints"] == {"k": 1, "required_capabilities": ["cap:x"]}


@pytest.mark.asyncio
async def test_non_pass_status_is_rejected_fail_closed():
    class Odd:
        async def validate(self, message):
            return StubResult("WARN")
    r = await make(echo_handler, evl=Odd()).handle_a2a_task(req(good_params()), credentials="Bearer good")
    assert r["result"]["status"]["state"] == "failed"


@pytest.mark.asyncio
async def test_evl_error_fails_closed():
    gw = make(echo_handler, evl=BrokenEVL())
    r = await gw.handle_a2a_task(req(good_params()), credentials="Bearer good")
    assert r["error"]["code"] == a2a.EVL_UNAVAILABLE and "result" not in r


@pytest.mark.asyncio
async def test_handler_failure_is_error_not_success():
    async def bad(task):
        raise RuntimeError("x")
    r = await make(bad).handle_a2a_task(req(good_params()), credentials="Bearer good")
    assert r["error"]["code"] == a2a.INTERNAL_ERROR and r["id"] == 7


@pytest.mark.asyncio
@pytest.mark.parametrize("params", [
    None, "str", [],
    {"message": None},
    {"message": {"parts": "nope"}},
    {"message": {"parts": ["notadict"]}},
    {"message": {"parts": [{"type": "text", "text": 5}]}},
    {"message": {"parts": [{"type": "text"}]}},
    {"id": 5, "message": {"parts": []}},
    {"message": {"parts": []}, "metadata": {"x-ocp": {"tags": "healthcare"}}},
    {"message": {"parts": []}, "metadata": {"x-ocp": {"consent_tokens": "t"}}},
    {"message": {"parts": []}, "metadata": {"x-ocp": []}},
])
async def test_malformed_params_return_32602(params):
    gw = make(echo_handler)
    r = await gw.handle_a2a_task(req(params, rid="abc"), credentials="Bearer good")
    assert r["error"]["code"] == a2a.INVALID_PARAMS and r["id"] == "abc"


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [None, [], "x", 5])
async def test_malformed_request_never_raises(bad):
    gw = make(echo_handler)
    r = await gw.handle_a2a_task(bad, credentials="Bearer good")
    assert r["error"]["code"] == a2a.INVALID_REQUEST and r["id"] is None


@pytest.mark.asyncio
async def test_unknown_method_echoes_id():
    gw = make(echo_handler)
    r = await gw.handle_a2a_task(req(good_params(), rid=99, method="tasks/nope"), credentials="Bearer good")
    assert r["error"]["code"] == a2a.METHOD_NOT_FOUND and r["id"] == 99


def test_agent_card_honest():
    card = make(echo_handler).get_agent_card()
    assert card["url"] == CFG["url"]
    assert card["capabilities"]["streaming"] is False
    assert card["capabilities"]["pushNotifications"] is False
    assert card["securitySchemes"] and card["security"]
    gw = a2a.OCPA2AGateway(evl=StubEVL(), config=CFG,
                           agent_card={"name": "x", "capabilities": {"streaming": True}})
    assert gw.get_agent_card()["capabilities"]["streaming"] is False


def test_gateway_did_stable():
    assert make().agent_id == make().agent_id
    gw = a2a.OCPA2AGateway(evl=StubEVL(), config={**CFG, "gateway_did": "did:ocp:gateway:fixed"})
    assert gw.agent_id == "did:ocp:gateway:fixed"
    with pytest.raises(ValueError):
        a2a.OCPA2AGateway(evl=StubEVL(), config={})  # no url -> no real card


@pytest.mark.asyncio
async def test_message_id_server_generated_and_unique_even_with_same_client_id():
    evl = StubEVL()
    gw = make(echo_handler, evl=evl)
    for _ in range(3):
        await gw.handle_a2a_task(req(good_params()), credentials="Bearer good")
    ids = [m["message_id"] for m in evl.seen]
    assert len(set(ids)) == 3 and all("task-1" not in i for i in ids)
    assert all(m["metadata"]["client_task_id"] == "task-1" for m in evl.seen)
    p = good_params(metadata={"x-ocp": {"message_id": "a2a-evil", "ethics": {"message_id": "a2a-evil"}}})
    p["message_id"] = "a2a-evil"
    await gw.handle_a2a_task(req(p), credentials="Bearer good")
    assert evl.seen[-1]["message_id"] != "a2a-evil"


@pytest.mark.asyncio
async def test_human_approval_forwarded_verbatim_without_synthesised_bindings():
    evl = StubEVL()
    gw = make(echo_handler, evl=evl)
    approval = {"approver": "did:h", "approved_at": "2026-01-01T00:00:00Z", "signature": "00"}
    p = good_params(metadata={"x-ocp": {"human_approval": dict(approval), "consent_subject": "s1"}})
    await gw.handle_a2a_task(req(p), credentials="Bearer good")
    ethics = evl.seen[-1]["metadata"]["ethics"]
    assert ethics["human_approval"] == approval  # no message_id / task_hash added
    assert ethics["consent_subject"] == "s1"
    sent = dict(approval, message_id="m-x", task_hash="h-x")
    p = good_params(metadata={"x-ocp": {"human_approval": sent}})
    await gw.handle_a2a_task(req(p), credentials="Bearer good")
    assert evl.seen[-1]["metadata"]["ethics"]["human_approval"] == sent


@pytest.mark.asyncio
async def test_human_approval_wrong_type_is_invalid_params():
    gw = make(echo_handler)
    p = good_params(metadata={"x-ocp": {"human_approval": "yes"}})
    r = await gw.handle_a2a_task(req(p), credentials="Bearer good")
    assert r["error"]["code"] == a2a.INVALID_PARAMS
