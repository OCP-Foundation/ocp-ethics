"""Streamable HTTP Transport — Stateless, gateway-friendly. Enhancement #3.

Hardening: header injection (CR/LF/control chars) is rejected, base URLs must be
https (plain http only for loopback), only known endpoints can be addressed, and
caller-supplied header dicts are never mutated.
"""
import re, uuid
from dataclasses import dataclass, field
from urllib.parse import urlsplit

_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_HEADER_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_TOKEN = re.compile(r"[A-Za-z0-9\-._~+/]+=*")          # RFC 6750 b64token; always used with fullmatch
_TENANT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _check_header(name, value):
    if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
        raise ValueError(f"invalid header name: {name!r}")
    if not isinstance(value, str) or _CTRL.search(value):
        raise ValueError(f"invalid header value for {name} (control characters not allowed)")


@dataclass
class HTTPRequest:
    method:str="POST"; path:str="/ocp/v1/messages"; headers:dict=field(default_factory=dict); body:dict=field(default_factory=dict); request_id:str=""
    def __post_init__(self):
        if not self.request_id: self.request_id=f"req-{uuid.uuid4()}"
        self.headers = dict(self.headers)  # never mutate the caller's dict
        self.headers.setdefault("Content-Type","application/json"); self.headers.setdefault("X-OCP-Request-ID",self.request_id)
        for k, v in self.headers.items():
            _check_header(k, v)

class StreamableHTTPTransport:
    ENDPOINTS={"send_message":"/ocp/v1/messages","stream":"/ocp/v1/messages/stream","discover":"/ocp/v1/registry/discover","bond":"/ocp/v1/bonds","ethics_status":"/ocp/v1/ethics/status","evl_stats":"/ocp/v1/ethics/evl/stats","eal_query":"/ocp/v1/ethics/eal/query","pur_version":"/ocp/v1/ethics/pur/version","cascade":"/ocp/v1/ethics/cascade/active"}
    def __init__(self, base_url="http://localhost:8420"):
        parts = urlsplit(base_url)
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or not host:
            raise ValueError("base_url must be an absolute http(s) URL")
        if parts.username or parts.password:
            raise ValueError("credentials in base_url are not allowed")
        if parts.scheme == "http" and host not in _LOOPBACK:
            raise ValueError("plain http is only allowed for localhost; use https")
        if _CTRL.search(base_url) or " " in base_url:
            raise ValueError("invalid characters in base_url")
        self.base_url=base_url.rstrip("/")
    def build_request(self, endpoint, payload=None, auth_token=None):
        if endpoint in self.ENDPOINTS:
            path = self.ENDPOINTS[endpoint]
        elif endpoint in self.ENDPOINTS.values():
            path = endpoint
        else:
            raise ValueError(f"unknown endpoint: {endpoint!r}")
        r=HTTPRequest(path=path,body=dict(payload or {}))
        if auth_token:
            if not isinstance(auth_token, str) or _CTRL.search(auth_token) or not _TOKEN.fullmatch(auth_token):
                raise ValueError("invalid auth_token (illegal characters)")
            r.headers["Authorization"]=f"Bearer {auth_token}"
        return r
    def build_gateway_headers(self, req, tenant_id=None):
        h={k: v for k, v in req.headers.items() if k.lower()!="x-ocp-tenant-id"}  # copy; tenant only from trusted arg
        h["X-OCP-Protocol"]="ocp/1.0"
        if tenant_id:
            if not isinstance(tenant_id, str) or not _TENANT.fullmatch(tenant_id):
                raise ValueError("invalid tenant_id")
            h["X-OCP-Tenant-ID"]=tenant_id
        for k, v in h.items():
            _check_header(k, v)
        return h
