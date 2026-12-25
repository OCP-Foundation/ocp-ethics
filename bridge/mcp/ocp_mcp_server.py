"""
ocp-mcp-server - MCP server exposing OCP as MCP tools.
Enhancement #1: Native MCP transport.

Any MCP-compatible host (Claude, ChatGPT, Cursor) can call:
  ocp_discover(domain="healthcare")
  ocp_bond(peer_id="did:ocp:...")
  ocp_share_knowledge(receiver="did:ocp:...", domain=..., insight=...)
  ocp_ethics_status()

Honesty rule: a tool only reports success for work that was actually performed.
Tools are wired to an OCP node through an injectable ``node_client`` (default:
an HTTP client built from ``ocp_node_url``). When no node is configured, or a
feature has no node route, the tool returns an MCP tool error (isError: true)
saying so - never a made-up "queued" / "initiated" status.
"""
import asyncio
import inspect
import json
import sys
import uuid
import urllib.error
import urllib.parse
import urllib.request

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


class NodeClientError(Exception):
    pass


async def _maybe_await(value):
    if inspect.isawaitable(value):
        return await value
    return value


LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")


def validate_node_url(url: str, allowed_hosts=None) -> str:
    """Validate an OCP node URL (SSRF guard).

    * ``allowed_hosts`` is MANDATORY (default deny): a non-empty list/tuple/set of
      host names; the URL host must be one of them.
    * https only; plain http is accepted solely for loopback hosts.
    * a host is required and credentials must not be embedded.
    """
    if not isinstance(url, str):
        raise ValueError("ocp_node_url must be a string")
    if isinstance(allowed_hosts, (str, bytes)) or not isinstance(allowed_hosts, (list, tuple, set, frozenset))             or not allowed_hosts or not all(isinstance(h, str) and h for h in allowed_hosts):
        raise ValueError("allowed_hosts (non-empty list of host names) is required when a node URL is configured")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("ocp_node_url scheme must be http or https")
    if not parsed.hostname:
        raise ValueError("ocp_node_url must include a host")
    if parsed.username or parsed.password:
        raise ValueError("ocp_node_url must not embed credentials")
    host = parsed.hostname.lower()
    if parsed.scheme == "http" and host not in LOOPBACK_HOSTS:
        raise ValueError("ocp_node_url must use https (http is only allowed for loopback hosts)")
    if host not in {h.lower() for h in allowed_hosts}:
        raise ValueError(f"ocp_node_url host {parsed.hostname!r} is not in the allow-list")
    return url.rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None  # never follow redirects (SSRF hardening)


class HttpNodeClient:
    """Minimal JSON-over-HTTP client for an OCP node. Paths are fixed by the server, never by tool input."""

    def __init__(self, base_url: str, allowed_hosts=None, timeout: float = 10.0, auth_token: str = None):
        self.base_url = validate_node_url(base_url, allowed_hosts)
        self.timeout = timeout
        # Optional bearer credential for the node. Only ever sent to the validated base URL
        # (https, or loopback http), and never echoed in errors.
        if auth_token is not None and (not isinstance(auth_token, str) or not auth_token
                                       or "\r" in auth_token or "\n" in auth_token):
            raise ValueError("auth_token must be a non-empty single-line string")
        self._auth_token = auth_token
        self._opener = urllib.request.build_opener(_NoRedirect)

    def request(self, method: str, path: str, payload=None) -> dict:
        data = json.dumps(payload).encode() if payload is not None else None
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._auth_token:
            headers["Authorization"] = f"Bearer {self._auth_token}"
        req = urllib.request.Request(self.base_url + path, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(1_000_000)
        except urllib.error.HTTPError as e:
            raise NodeClientError(f"node returned HTTP {e.code}")
        except Exception as e:
            raise NodeClientError(f"node request failed: {type(e).__name__}")
        try:
            return json.loads(body.decode() or "{}")
        except ValueError:
            raise NodeClientError("node returned a non-JSON response")


_TYPE_CHECKS = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
}


def validate_arguments(args, schema: dict, path: str = "arguments"):
    """Tiny JSON-Schema subset validator (type, required, properties, items). Returns error string or None."""
    t = schema.get("type")
    if t:
        check = _TYPE_CHECKS.get(t)
        if check and not check(args):
            return f"{path} must be of type {t}"
    if t == "object":
        for req in schema.get("required", []):
            if req not in args:
                return f"{path}.{req} is required"
        for key, sub in schema.get("properties", {}).items():
            if key in args:
                err = validate_arguments(args[key], sub, f"{path}.{key}")
                if err:
                    return err
    if t == "array" and "items" in schema:
        for i, item in enumerate(args):
            err = validate_arguments(item, schema["items"], f"{path}[{i}]")
            if err:
                return err
    return None


class OCPMCPServer:
    """MCP server that wraps OCP operations as MCP tools."""

    TOOLS = [
        {
            "name": "ocp_discover",
            "description": "Discover OCP agents by domain. Requires a configured OCP node/registry.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to search, e.g. 'healthcare.oncology'"},
                    "min_trust_level": {"type": "integer", "description": "Minimum trust level (0-4)", "default": 0}
                },
                "required": ["domain"]
            }
        },
        {
            "name": "ocp_bond",
            "description": "Request a trust bond with an OCP agent via the configured node. Reports the node's actual response.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "peer_id": {"type": "string", "description": "DID of the agent to bond with"},
                    "permissions": {"type": "object", "description": "Bond permissions (optional)"}
                },
                "required": ["peer_id"]
            }
        },
        {
            "name": "ocp_share_knowledge",
            "description": "Share a knowledge payload through OCP (regulated domains need consent_tokens). The payload is validated by the EVL and only delivered if a node is configured; the real result is returned.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "receiver": {"type": "string", "description": "DID of the receiving agent"},
                    "domain": {"type": "string", "description": "Knowledge domain"},
                    "insight": {"type": "string", "description": "The knowledge content to share"},
                    "bias_disclosure": {"type": "object", "description": "Optional bias disclosure"},
                    "consent_tokens": {"type": "array", "items": {"type": "object"},
                                       "description": "Optional consent tokens (ConsentToken.to_dict()) for regulated domains"},
                    "consent_subject": {"type": "string",
                                        "description": "Optional data subject the consent tokens must be bound to"},
                    "human_approval": {"type": "object",
                                       "description": "Optional human approval record, passed through verbatim to the EVL (must carry BOTH message_id and task_hash; the A2A gateway generates message_id server-side, so physical-actuator tasks over A2A fail closed until a pre-registration flow exists)"}
                },
                "required": ["receiver", "domain", "insight"]
            }
        },
        {
            "name": "ocp_ethics_status",
            "description": "Report the real EVL/EAL state if wired in, otherwise 'unknown'.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "ocp_consensus_initiate",
            "description": "Initiate a multi-agent consensus vote (not implemented by this bridge: always returns a tool error).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "topic": {"type": "string", "description": "The question to vote on"},
                    "participants": {"type": "array", "items": {"type": "string"}, "description": "DIDs of participating agents"},
                    "deadline_seconds": {"type": "integer", "default": 300}
                },
                "required": ["topic", "participants"]
            }
        }
    ]

    def __init__(self, ocp_node_url: str = None, node_client=None, evl=None, eal=None,
                 sender_id: str = None, allowed_hosts=None, node_auth_token: str = None,
                 allowed_bond_permissions=None, bond_approver=None):
        """``node_auth_token``: bearer credential sent to the node by the built-in HTTP client.
        ``allowed_bond_permissions``: permission names ``ocp_bond`` may request (default deny: none, so a
        model-supplied ``permissions`` object must be empty). ``bond_approver``: optional callable
        ``(peer_id, permissions) -> bool`` (sync or async), e.g. a human confirmation; a bond is sent only if it
        returns True. The tool arguments come from a model and may be prompt-injected, so neither the peer nor the
        permissions are trusted."""
        self.ocp_node_url = validate_node_url(ocp_node_url, allowed_hosts) if ocp_node_url else None
        if node_client is None and self.ocp_node_url:
            node_client = HttpNodeClient(self.ocp_node_url, allowed_hosts, auth_token=node_auth_token)
        if allowed_bond_permissions is not None and (
                isinstance(allowed_bond_permissions, (str, bytes))
                or not all(isinstance(p, str) for p in allowed_bond_permissions)):
            raise ValueError("allowed_bond_permissions must be a collection of permission names")
        self.allowed_bond_permissions = frozenset(allowed_bond_permissions or ())
        self.bond_approver = bond_approver
        self.node_client = node_client
        self.evl = evl
        self.eal = eal
        self.sender_id = sender_id
        self._tools = {t["name"]: t for t in self.TOOLS}

    # ------------------------------------------------------------ JSON-RPC
    def handle_request(self, request):
        """Synchronous entry point (stdio). Returns a response dict, a list for batches, or None."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.handle_request_async(request))
        return self._error(self._safe_id(request), INTERNAL_ERROR,
                           "handle_request called inside a running event loop; use handle_request_async")

    async def handle_request_async(self, request):
        if isinstance(request, list):
            if not request:
                return self._error(None, INVALID_REQUEST, "Empty batch")
            out = [r for r in [await self._handle_one(item) for item in request] if r is not None]
            return out or None
        return await self._handle_one(request)

    @staticmethod
    def _safe_id(request):
        if isinstance(request, dict):
            rid = request.get("id")
            if rid is None or (isinstance(rid, (str, int, float)) and not isinstance(rid, bool)):
                return rid
        return None

    async def _handle_one(self, request):
        if not isinstance(request, dict):
            return self._error(None, INVALID_REQUEST, "Invalid request")
        is_notification = "id" not in request
        req_id = self._safe_id(request)
        try:
            response = await self._dispatch(request, req_id)
        except Exception as e:
            response = self._error(req_id, INTERNAL_ERROR, f"Internal error: {type(e).__name__}")
        return None if is_notification else response

    async def _dispatch(self, request, req_id):
        if "id" in request and request["id"] is not None and req_id is None:
            return self._error(None, INVALID_REQUEST, "Invalid request id")
        if request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
            return self._error(req_id, INVALID_REQUEST, "Invalid request")
        method = request["method"]
        params = request.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return self._error(req_id, INVALID_PARAMS, "params must be an object")

        if method == "initialize":
            requested = params.get("protocolVersion")
            if requested is not None and not isinstance(requested, str):
                return self._error(req_id, INVALID_PARAMS, "protocolVersion must be a string")
            version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
            return self._respond(req_id, {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "ocp-mcp-server", "version": "2.1.0"}
            })
        if method == "ping":
            return self._respond(req_id, {})
        if method == "tools/list":
            return self._respond(req_id, {"tools": self.TOOLS})
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str):
                return self._error(req_id, INVALID_PARAMS, "params.name must be a string")
            tool = self._tools.get(name)
            if tool is None:
                return self._error(req_id, INVALID_PARAMS, f"Unknown tool: {name}")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            err = validate_arguments(arguments, tool["inputSchema"])
            if err:
                return self._error(req_id, INVALID_PARAMS, f"Invalid arguments: {err}")
            try:
                result, is_error = await self._call_tool(name, arguments)
            except Exception as e:
                result, is_error = {"error": f"tool execution failed: {type(e).__name__}"}, True
            return self._respond(req_id, {
                "content": [{"type": "text", "text": json.dumps(result, indent=2, default=str)}],
                "isError": is_error})
        return self._error(req_id, METHOD_NOT_FOUND, f"Unknown method: {method}")

    # --------------------------------------------------------------- tools
    @staticmethod
    def _not_configured(what: str):
        return {"error": "not_implemented", "message": what}, True

    def _node(self, method, path, payload=None):
        try:
            return self.node_client.request(method, path, payload), False
        except NodeClientError as e:
            return {"error": "node_error", "message": str(e)}, True

    async def _call_tool(self, name: str, args: dict):
        """Returns (result_dict, is_error)."""
        if name == "ocp_discover":
            if self.node_client is None:
                return self._not_configured("No OCP node configured; discovery unavailable")
            payload = {"domain": args["domain"], "min_trust_level": args.get("min_trust_level", 0)}
            return self._node("POST", "/ocp/v1/registry/discover", payload)

        if name == "ocp_ethics_status":
            return self._ethics_status(), False

        if name == "ocp_share_knowledge":
            return await self._share_knowledge(args)

        if name == "ocp_bond":
            if self.node_client is None:
                return self._not_configured("No OCP node configured; bond request was NOT sent")
            peer_id = args["peer_id"]
            permissions = args.get("permissions") or {}
            if (len(peer_id) > 256 or not peer_id.startswith("did:")
                    or any(c.isspace() or ord(c) < 32 for c in peer_id)):
                return {"error": "invalid_peer_id", "message": "peer_id must be a DID (did:...) with no whitespace; bond NOT sent"}, True
            denied = sorted(str(k) for k in permissions if k not in self.allowed_bond_permissions)
            if denied:
                return {"error": "permission_not_allowed",
                        "message": f"bond permissions not allowed by this bridge: {denied}; bond NOT sent"}, True
            if self.bond_approver is not None:
                try:
                    approved = await _maybe_await(self.bond_approver(peer_id, dict(permissions)))
                except Exception:
                    approved = False
                if approved is not True:
                    return {"error": "bond_not_approved", "message": "bond was not approved; NOT sent"}, True
            return self._node("POST", "/ocp/v1/bonds", {"peer_id": peer_id, "permissions": dict(permissions)})

        if name == "ocp_consensus_initiate":
            return self._not_configured("Consensus initiation is not implemented by this bridge; no vote was started")

        return {"error": f"Unknown tool: {name}"}, True

    def _ethics_status(self) -> dict:
        status = {"evl_enabled": self.evl is not None, "evl_mode": "unknown", "eal_chain_length": "unknown"}
        if self.evl is not None:
            mode = getattr(self.evl, "mode", None)
            status["evl_mode"] = str(getattr(mode, "value", mode)) if mode is not None else "unknown"
            pur = getattr(self.evl, "pur", None)
            status["pur_loaded"] = pur is not None
        eal = self.eal if self.eal is not None else getattr(self.evl, "eal", None)
        if eal is not None:
            length = getattr(eal, "length", None)
            try:
                status["eal_chain_length"] = length() if callable(length) else length if length is not None else "unknown"
            except Exception:
                status["eal_chain_length"] = "unknown"
        return status

    async def _share_knowledge(self, args: dict):
        if self.evl is None:
            return self._not_configured("No EVL configured; knowledge was NOT validated or shared (fail closed)")
        if not self.sender_id:
            return self._not_configured("No sender identity configured for this bridge; knowledge was NOT shared")
        domain = args["domain"]
        tags = [domain] + ([domain.split(".")[0]] if "." in domain else [])
        payload = {"domain": domain, "insight": args["insight"]}
        ethics = {}
        if "bias_disclosure" in args:
            ethics["bias_disclosure"] = args["bias_disclosure"]
            payload["bias_disclosure"] = args["bias_disclosure"]
        for key in ("consent_tokens", "consent_subject", "human_approval"):
            if key in args:
                ethics[key] = args[key]
        message = {
            "ocp_version": "1.0",
            "message_id": f"msg-mcp-{uuid.uuid4()}",
            "message_type": "knowledge_share",
            "sender": {"agent_id": self.sender_id},
            "receiver": {"agent_id": args["receiver"]},
            "payload": payload,
            "metadata": {"tags": tags, "ethics": ethics},
        }
        evl_result = await self.evl.validate(message)
        evl_dict = evl_result.to_dict() if hasattr(evl_result, "to_dict") else {"status": getattr(evl_result, "status", "UNKNOWN")}
        if getattr(evl_result, "status", None) != "PASS":
            return {"delivered": False, "message_id": message["message_id"], "evl_result": evl_dict}, True
        if self.node_client is None:
            return {"delivered": False, "message_id": message["message_id"], "evl_result": evl_dict,
                    "error": "not_implemented", "message": "EVL passed but no OCP node configured; nothing was delivered"}, True
        node_result, is_error = self._node("POST", "/ocp/v1/messages", message)
        return {"delivered": not is_error, "message_id": message["message_id"],
                "evl_result": evl_dict, "node_response": node_result}, is_error

    def _respond(self, req_id, result):
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _error(self, req_id, code, message):
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def run_stdio(self):
        """Run as stdio MCP server."""
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except ValueError:
                response = self._error(None, PARSE_ERROR, "Parse error")
            else:
                try:
                    response = self.handle_request(request)
                except Exception as e:
                    response = self._error(self._safe_id(request), INTERNAL_ERROR, f"Internal error: {type(e).__name__}")
            if response is not None:
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()


if __name__ == "__main__":
    server = OCPMCPServer()
    server.run_stdio()
