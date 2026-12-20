"""
ocp-a2a-gateway - A2A-compatible gateway with EVL ethics wrapping.
Enhancement #15: Govern A2A's 150+ organizations.

Intercepts A2A task requests, authenticates the caller, runs the EVL and then
dispatches the task to a pluggable task handler.

Security properties:
  * Fails closed: the constructor refuses to build without an EVL, and any EVL
    result other than status == "PASS" (or any EVL error) rejects the task.
  * Sender identity comes from an authenticated credential (pluggable
    ``authenticator``), never from client supplied fields such as ``from``.
  * Tasks are only reported ``completed`` when a configured task handler
    actually ran them; with no handler the gateway answers "not implemented".
"""
import hashlib
import inspect
import uuid
from datetime import datetime, timezone

# JSON-RPC / gateway error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
UNAUTHENTICATED = -32001
NOT_IMPLEMENTED = -32004
EVL_UNAVAILABLE = -32005

SUPPORTED_METHODS = ("tasks/send", "message/send")


class InvalidParams(Exception):
    pass


async def _maybe_await(value):
    if inspect.isawaitable(value):
        return await value
    return value


class OCPA2AGateway:
    """
    A2A-compatible agent that wraps every task with OCP ethics.

    Usage:
        gateway = OCPA2AGateway(
            evl=evl, eal=eal,
            config={"url": "https://gw.example.org/a2a", "name": "gw"},
            authenticator=my_auth,        # callable(credentials) -> identity | None
            task_handler=my_handler)      # callable(task: dict) -> dict | str
        result = await gateway.handle_a2a_task(request, credentials="Bearer ...")

    ``authenticator`` may be sync or async and returns None/False for
    unauthenticated callers, or an agent id string / dict with ``agent_id``.
    ``task_handler`` may be sync or async and receives
    ``{"task_id", "message_id", "text", "sender", "ocp_message", "params"}``;
    it returns a string or a dict ``{"text", "state", "artifacts", "metadata"}``.
    """

    def __init__(self, evl=None, eal=None, agent_card=None, config=None,
                 authenticator=None, task_handler=None):
        if evl is None:
            raise ValueError("OCPA2AGateway requires an EVL (fail closed): evl must not be None")
        self.evl = evl
        self.eal = eal
        self.config = dict(config or {})
        self.authenticator = authenticator
        self.task_handler = task_handler
        self.auth_scheme = self.config.get("auth_scheme", "bearer")
        self.agent_id = self._derive_gateway_did()
        self.agent_card = self._build_card(agent_card)

    # ------------------------------------------------------------------ setup
    def _derive_gateway_did(self) -> str:
        explicit = self.config.get("gateway_did") or self.config.get("agent_id")
        if explicit:
            return explicit
        seed = f"{self.config.get('name', 'ocp-a2a-gateway')}|{self.config.get('url', '')}"
        return "did:ocp:gateway:" + hashlib.sha256(seed.encode()).hexdigest()[:16]

    def _security_block(self) -> dict:
        scheme = self.auth_scheme
        if scheme == "apiKey":
            defn = {"type": "apiKey", "in": "header", "name": self.config.get("api_key_header", "X-API-Key")}
        elif scheme == "oauth2":
            defn = {"type": "oauth2", "flows": {"clientCredentials": {
                "tokenUrl": self.config.get("token_url", ""), "scopes": {}}}}
        else:
            defn = {"type": "http", "scheme": "bearer"}
        return {"securitySchemes": {scheme: defn}, "security": [{scheme: []}]}

    def _build_card(self, agent_card) -> dict:
        if agent_card is None:
            url = self.config.get("url")
            if not url:
                raise ValueError("config['url'] is required to build the agent card")
            card = {
                "name": self.config.get("name", "OCP Ethics Gateway"),
                "description": "A2A gateway with OCP Ethics Validation Layer",
                "url": url,
                "version": "2.1.0",
                "skills": [{
                    "id": "governance/ethics-validation",
                    "name": "Ethics Validation",
                    "description": "Validates A2A tasks against OCP Ethics Bible v2.1",
                    "tags": ["governance", "ethics", "compliance"],
                }],
                "x-ocp": {
                    "agent_id": self.agent_id,
                    "evl_enabled": True,
                    "risk_tier": "high",
                    "ethics_contact": self.config.get("ethics_contact", "gateway@opencognitionprotocol.org"),
                },
            }
        else:
            card = dict(agent_card)
        # Never advertise features that are not implemented.
        caps = dict(card.get("capabilities") or {})
        caps["streaming"] = False
        caps["pushNotifications"] = False
        card["capabilities"] = caps
        for k, v in self._security_block().items():
            card.setdefault(k, v)
        return card

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _request_id(a2a_request):
        if isinstance(a2a_request, dict):
            rid = a2a_request.get("id")
            if rid is None or isinstance(rid, (str, int, float)):
                return rid
        return None

    @staticmethod
    def _rpc_error(req_id, code, message, data=None):
        err = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    async def _authenticate(self, credentials):
        if self.authenticator is None or credentials is None:
            return None
        try:
            ident = await _maybe_await(self.authenticator(credentials))
        except Exception:
            return None
        if not ident:
            return None
        if isinstance(ident, dict):
            ident = ident.get("agent_id") or ident.get("sub")
        if not isinstance(ident, str) or not ident:
            return None
        return ident if ident.startswith("did:") else f"did:a2a:{ident}"

    @staticmethod
    def _extract_text(message) -> str:
        if not isinstance(message, dict):
            raise InvalidParams("params.message must be an object")
        parts = message.get("parts", [])
        if not isinstance(parts, list):
            raise InvalidParams("message.parts must be a list")
        texts = []
        for p in parts:
            if not isinstance(p, dict):
                raise InvalidParams("each message part must be an object")
            kind = p.get("type", p.get("kind"))
            if kind == "text":
                text = p.get("text")
                if not isinstance(text, str):
                    raise InvalidParams("text part requires a string 'text'")
                texts.append(text)
        return " ".join(texts)

    @staticmethod
    def _extract_ocp_ext(params: dict, message: dict) -> dict:
        """Locate the x-ocp extension: params['x-ocp'], params.metadata['x-ocp'] or message.metadata['x-ocp']."""
        for holder in (params, params.get("metadata"), message.get("metadata")):
            if isinstance(holder, dict) and "x-ocp" in holder:
                ext = holder["x-ocp"]
                if not isinstance(ext, dict):
                    raise InvalidParams("x-ocp extension must be an object")
                return ext
        return {}

    def _a2a_to_ocp(self, a2a_request: dict, sender: str, task_id: str, message_id: str):
        """Convert A2A task to OCP message format. Raises InvalidParams."""
        params = a2a_request["params"]
        message = params.get("message")
        text = self._extract_text(message)
        ext = self._extract_ocp_ext(params, message)

        tags = ext.get("tags", [])
        ethics = ext.get("ethics", {})
        constraints = ext.get("constraints", {})
        capabilities = ext.get("capabilities", [])
        tokens = ext.get("consent_tokens", [])
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            raise InvalidParams("x-ocp.tags must be a list of strings")
        if not isinstance(ethics, dict):
            raise InvalidParams("x-ocp.ethics must be an object")
        if not isinstance(constraints, dict):
            raise InvalidParams("x-ocp.constraints must be an object")
        if not isinstance(capabilities, list) or not all(isinstance(c, str) for c in capabilities):
            raise InvalidParams("x-ocp.capabilities must be a list of strings")
        if not isinstance(tokens, list):
            raise InvalidParams("x-ocp.consent_tokens must be a list")

        # human_approval / consent_subject are forwarded verbatim from the caller's
        # x-ocp block (also accepted under x-ocp.ethics). The gateway never
        # synthesises message_id / task_hash bindings: the EVL verifies whatever the
        # approver actually signed. KNOWN LIMITATION: an approval needs BOTH message_id
        # and task_hash, but message_id is generated server-side per request and cannot
        # be known to the approver in advance, so physical-actuator tasks fail closed
        # over A2A (EVL-008) until a pre-registration flow exists.
        ethics = dict(ethics)
        for key in ("human_approval", "consent_subject"):
            if key in ext:
                ethics[key] = ext[key]
        if "human_approval" in ethics and not isinstance(ethics["human_approval"], dict):
            raise InvalidParams("x-ocp.human_approval must be an object")
        if "consent_subject" in ethics and not isinstance(ethics["consent_subject"], str):
            raise InvalidParams("x-ocp.consent_subject must be a string")
        constraints = dict(constraints)
        if tokens:
            ethics["consent_tokens"] = list(tokens)
        if capabilities:
            constraints["required_capabilities"] = list(capabilities)

        return {
            "message_id": message_id,
            "message_type": "task_request",
            "sender": {"agent_id": sender},
            "receiver": {"agent_id": self.agent_id},
            "payload": {"content": text, "constraints": constraints},
            # client_task_id is metadata only, so the EVL task_hash (message_type +
            # payload) stays predictable for approvers.
            "metadata": {"tags": list(tags), "ethics": ethics, "client_task_id": task_id},
        }, text

    # ------------------------------------------------------------------ main
    async def handle_a2a_task(self, a2a_request, credentials=None) -> dict:
        """Process an A2A task request through the OCP EVL. Never raises."""
        req_id = self._request_id(a2a_request)
        try:
            return await self._handle(a2a_request, credentials, req_id)
        except Exception as e:  # fail closed, never leak internals
            return self._rpc_error(req_id, INTERNAL_ERROR, f"Internal error: {type(e).__name__}")

    async def _handle(self, a2a_request, credentials, req_id) -> dict:
        if not isinstance(a2a_request, dict) or a2a_request.get("jsonrpc") != "2.0":
            return self._rpc_error(req_id, INVALID_REQUEST, "Invalid JSON-RPC request")

        # Authenticate before anything else.
        sender = await self._authenticate(credentials)
        if sender is None:
            return self._rpc_error(req_id, UNAUTHENTICATED, "Unauthenticated")

        method = a2a_request.get("method")
        if not isinstance(method, str):
            return self._rpc_error(req_id, INVALID_REQUEST, "Missing method")
        if method not in SUPPORTED_METHODS:
            return self._rpc_error(req_id, METHOD_NOT_FOUND, f"Unknown method: {method}")

        params = a2a_request.get("params")
        if not isinstance(params, dict):
            return self._rpc_error(req_id, INVALID_PARAMS, "params must be an object")
        raw_tid = params.get("id")
        if raw_tid is not None and (not isinstance(raw_tid, str) or not raw_tid):
            return self._rpc_error(req_id, INVALID_PARAMS, "params.id must be a non-empty string")
        task_id = raw_tid or str(uuid.uuid4())
        # message_id is ALWAYS server generated (unique per request): a client chosen
        # id would make approvals replayable and let callers cause collisions. The
        # client's task id is only kept as a correlation field (client_task_id).
        message_id = f"a2a-{uuid.uuid4()}"

        try:
            ocp_message, text = self._a2a_to_ocp(a2a_request, sender, task_id, message_id)
        except InvalidParams as e:
            return self._rpc_error(req_id, INVALID_PARAMS, str(e))

        # EVL validation: anything other than an explicit PASS is a rejection.
        try:
            evl_result = await self.evl.validate(ocp_message)
        except Exception:
            return self._rpc_error(req_id, EVL_UNAVAILABLE, "Ethics validation unavailable; request rejected")
        status = getattr(evl_result, "status", None)
        if status != "PASS":
            return self._a2a_error(req_id, task_id, evl_result, message_id)

        if hasattr(evl_result, "to_dict"):
            evl_dict = evl_result.to_dict()
        else:
            evl_dict = {"status": status}
        ethics_metadata = {
            "x-ocp-evl-result": evl_dict,
            "x-ocp-gateway": self.agent_id,
            "x-ocp-message-id": message_id,
            "x-ocp-timestamp": datetime.now(timezone.utc).isoformat(),
        }

        if self.task_handler is None:
            return self._rpc_error(req_id, NOT_IMPLEMENTED,
                                   "Not implemented: no task handler configured",
                                   {"task_id": task_id, "message_id": message_id})

        task = {"task_id": task_id, "message_id": message_id, "text": text,
                "sender": sender, "ocp_message": ocp_message, "params": params}
        try:
            out = await _maybe_await(self.task_handler(task))
        except Exception:
            return self._rpc_error(req_id, INTERNAL_ERROR, "Task handler failed",
                                   {"task_id": task_id, "message_id": message_id})

        if isinstance(out, str):
            out = {"text": out}
        if not isinstance(out, dict):
            return self._rpc_error(req_id, INTERNAL_ERROR, "Task handler returned an invalid result")
        state = out.get("state", "completed")
        artifacts = out.get("artifacts")
        if artifacts is None:
            artifacts = [{"parts": [{"type": "text", "text": str(out.get("text", ""))}]}]
        artifacts = [dict(a, metadata={**(a.get("metadata") or {}), **ethics_metadata})
                     if isinstance(a, dict) else a for a in artifacts]
        return {"jsonrpc": "2.0", "id": req_id,
                "result": {"id": task_id, "message_id": message_id,
                           "client_task_id": task_id,
                           "status": {"state": state}, "artifacts": artifacts}}

    def _a2a_error(self, req_id, task_id: str, evl_result, message_id: str = None) -> dict:
        code = getattr(evl_result, "code", None)
        code = getattr(code, "value", code) or "unknown"
        reason = getattr(evl_result, "reason", None) or "unknown"
        return {
            "jsonrpc": "2.0", "id": req_id,
            "result": {
                "id": task_id,
                "client_task_id": task_id,
                "message_id": message_id,
                "status": {"state": "failed",
                           "message": {"role": "agent", "parts": [{"type": "text",
                               "text": f"OCP Ethics rejection: {code} - {reason}"}]}}
            }
        }

    def get_agent_card(self) -> dict:
        """Return A2A-compatible Agent Card with OCP extensions."""
        return self.agent_card
