"""Config-lint tests: all three gateways must implement gateway/ROUTES.md.

JSON (AWS) is always parsed. YAML (Envoy, Kong) is parsed with PyYAML when it
is installed; text-level checks always run so the lint is never silently empty.
"""
import json
import pathlib
import re

import pytest

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

needs_yaml = pytest.mark.skipif(yaml is None, reason="PyYAML not installed; structural YAML tests skipped (text checks still run)")

ROOT = pathlib.Path(__file__).resolve().parent.parent
GW = ROOT / "gateway"
ROUTES_MD = (GW / "ROUTES.md").read_text(encoding="utf-8")
ENVOY_TXT = (GW / "envoy" / "envoy.yaml").read_text(encoding="utf-8")
KONG_TXT = (GW / "kong" / "kong.yml").read_text(encoding="utf-8")
AWS = json.loads((GW / "aws" / "api-gateway.json").read_text(encoding="utf-8"))


def manifest_routes():
    rows = re.findall(r"^\|\s*(GET|POST|PUT|DELETE|PATCH)\s*\|\s*(/\S+)\s*\|\s*(\S+)\s*\|\s*(\d+)\s*\|", ROUTES_MD, re.M)
    return {(m, p, s, int(port)) for m, p, s, port in rows}


def test_manifest_nonempty_and_matches_sdk_registry_port():
    routes = manifest_routes()
    assert len(routes) >= 4
    cfg = (ROOT / "sdk" / "python" / "ocp" / "ethics" / "config.py").read_text(encoding="utf-8")
    m = re.search(r'registry_url\s*:\s*str\s*=\s*"https?://[^:/"]+:(\d+)(/[^"]*)"', cfg)
    assert m, "could not find registry_url default in SDK config"
    port, prefix = int(m.group(1)), m.group(2)
    registry_routes = [r for r in routes if r[1].startswith(prefix + "/registry")]
    assert registry_routes and all(r[3] == port for r in registry_routes)


# ------------------------------------------------------------------ AWS
def test_aws_routes_match_manifest():
    got = set()
    for path, ops in AWS["paths"].items():
        for method, op in ops.items():
            uri = op["x-amazon-apigateway-integration"]["uri"]
            port = int(re.search(r":(\d+)/", uri).group(1))
            got.add((method.upper(), path, port))
    assert got == {(m, p, port) for m, p, _s, port in manifest_routes()}


def test_aws_https_backends_no_unresolved_vars():
    for path, ops in AWS["paths"].items():
        for op in ops.values():
            uri = op["x-amazon-apigateway-integration"]["uri"]
            assert uri.startswith("https://"), uri
            assert "${OCP_NODE_URL}" not in uri
            assert re.match(r"https://\$\{stageVariables\.\w+\}:\d+/", uri), uri
            assert op["x-amazon-apigateway-integration"]["type"] in ("http_proxy", "http")


def test_aws_auth_present_everywhere():
    schemes = AWS["components"]["securitySchemes"]
    assert schemes and AWS["security"]
    for name in (n for req in AWS["security"] for n in req):
        assert name in schemes
    for ops in AWS["paths"].values():
        for op in ops.values():
            assert op.get("security", AWS["security"]) != []
    assert any("x-amazon-apigateway-authorizer" in s for s in schemes.values())


def test_aws_validators_and_throttling():
    assert "all" in AWS["x-amazon-apigateway-request-validators"]
    assert AWS["x-amazon-apigateway-request-validator"] == "all"
    for ops in AWS["paths"].values():
        for op in ops.values():
            assert op["x-amazon-apigateway-request-validator"] == "all"
    assert "throttl" in json.dumps(AWS).lower()


def test_aws_gateway_and_tenant_headers_overwritten():
    for ops in AWS["paths"].values():
        for op in ops.values():
            rp = op["x-amazon-apigateway-integration"]["requestParameters"]
            assert rp["integration.request.header.X-OCP-Gateway"] == "'aws-apigw'"
            assert "authorizer" in rp["integration.request.header.X-OCP-Tenant-ID"]


# ---------------------------------------------------------------- Envoy
def test_envoy_text_checks():
    t = ENVOY_TXT
    assert "DownstreamTlsContext" in t and "UpstreamTlsContext" in t
    assert "jwt_authn" in t or "ext_authz" in t
    assert "local_ratelimit" in t
    assert "access_log" in t
    assert re.search(r"normalize_path:\s*true", t) and re.search(r"merge_slashes:\s*true", t)
    assert "OVERWRITE_IF_EXISTS_OR_ADD" in t
    assert 'domains: ["*"]' not in t and "domains: ['*']" not in t
    assert 'prefix: "/ocp/v1/"' not in t
    assert "x-ocp-tenant-id" in t and "max_request_bytes" in t and "timeout:" in t
    for method, path, _s, port in manifest_routes():
        assert f'path: "{path}"' in t, path
        assert f"port_value: {port}" in t


@needs_yaml
def test_envoy_structure():
    doc = yaml.safe_load(ENVOY_TXT)
    lst = doc["static_resources"]["listeners"][0]
    chain = lst["filter_chains"][0]
    assert chain["transport_socket"]["typed_config"]["common_tls_context"]["tls_certificates"]
    hcm = chain["filters"][0]["typed_config"]
    vh = hcm["route_config"]["virtual_hosts"][0]
    assert "*" not in vh["domains"]
    got = set()
    clusters = {c["name"]: c for c in doc["static_resources"]["clusters"]}
    for r in vh["routes"]:
        assert "path" in r["match"] and "prefix" not in r["match"]
        method = r["match"]["headers"][0]["string_match"]["exact"]
        sa = clusters[r["route"]["cluster"]]["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]["socket_address"]
        got.add((method, r["match"]["path"], sa["port_value"]))
    assert got == {(m, p, port) for m, p, _s, port in manifest_routes()}
    for c in clusters.values():
        assert "transport_socket" in c
    for h in vh["request_headers_to_add"]:
        assert h["append_action"] == "OVERWRITE_IF_EXISTS_OR_ADD"


# ----------------------------------------------------------------- Kong
def test_kong_text_checks():
    t = KONG_TXT
    assert re.search(r"name:\s*(jwt|key-auth)\b", t) and re.search(r"name:\s*acl\b", t)
    assert "http://" not in t.replace("# ", "#") or all("http://" not in l for l in t.splitlines() if not l.strip().startswith("#"))
    assert "limit_by: consumer" in t and "policy: redis" in t
    assert "$(latency)" not in t
    assert "request-size-limiting" in t
    assert "strip_path: true" not in t
    assert 'origins: ["*"]' not in t
    assert "remove:" in t and "X-OCP-Tenant-ID" in t and "X-OCP-Gateway" in t


@needs_yaml
def test_kong_structure():
    doc = yaml.safe_load(KONG_TXT)
    got = set()
    for svc in doc["services"]:
        assert svc["protocol"] == "https"
        for r in svc["routes"]:
            assert r["strip_path"] is False
            assert len(r["paths"]) == 1 and r["paths"][0].startswith("~") and r["paths"][0].endswith("$")
            path = r["paths"][0][1:-1]
            for m in r["methods"]:
                got.add((m, path, svc["port"]))
    assert got == {(m, p, port) for m, p, _s, port in manifest_routes()}
    plugins = {p["name"]: p for p in doc["plugins"]}
    assert "jwt" in plugins or "key-auth" in plugins
    assert plugins["rate-limiting"]["config"]["limit_by"] == "consumer"
    cors = plugins["cors"]["config"]
    assert "*" not in cors["origins"]
    rt = plugins["request-transformer"]["config"]
    assert set(rt["remove"]["headers"]) >= {"X-OCP-Gateway", "X-OCP-Tenant-ID"}


# ---------------------------------------------------- cross-gateway parity
def test_all_gateways_expose_same_routes_text_level():
    expected = {(p, port) for _m, p, _s, port in manifest_routes()}
    aws = {(p, int(re.search(r":(\d+)/", op["x-amazon-apigateway-integration"]["uri"]).group(1)))
           for p, ops in AWS["paths"].items() for op in ops.values()}
    envoy = {(p, None) for p in re.findall(r'path: "(/ocp/v1/[^"]+)"', ENVOY_TXT)}
    kong = {(p, None) for p in re.findall(r'"~(/ocp/v1/[^$"]+)\$"', KONG_TXT)}
    assert aws == expected
    assert {p for p, _ in envoy} == {p for p, _ in expected}
    assert {p for p, _ in kong} == {p for p, _ in expected}


# ------------------------------------------------ upstream trust and fail-closed settings
def _clusters():
    return {c["name"]: c for c in yaml.safe_load(ENVOY_TXT)["static_resources"]["clusters"]}


def _jwt_provider():
    hcm = yaml.safe_load(ENVOY_TXT)["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
    f = next(f for f in hcm["http_filters"] if f["name"].endswith("jwt_authn"))
    return f["typed_config"]["providers"]["ocp_jwt"]


@needs_yaml
def test_envoy_every_cluster_validates_san():
    for name, c in _clusters().items():
        v = c["transport_socket"]["typed_config"]["common_tls_context"]["validation_context"]
        sans = v["match_typed_subject_alt_names"]
        assert sans and sans[0]["san_type"] == "DNS", name
    jwks = _clusters()["jwks_cluster"]["transport_socket"]["typed_config"]
    assert jwks["common_tls_context"]["validation_context"]["match_typed_subject_alt_names"][0]["matcher"]["exact"] == "idp.example.org"


@needs_yaml
def test_envoy_upstream_clusters_present_client_certificate():
    for name in ("ocp_node_cluster", "ocp_registry_cluster"):
        ctx = _clusters()[name]["transport_socket"]["typed_config"]["common_tls_context"]
        assert ctx["tls_certificates"][0]["certificate_chain"]["filename"]
        assert ctx["tls_certificates"][0]["private_key"]["filename"]


@needs_yaml
def test_envoy_jwt_requires_exp_aud_and_bounded_skew():
    p = _jwt_provider()
    assert p["require_expiration"] is True
    assert 0 <= p["clock_skew_seconds"] <= 60
    assert p["audiences"]


def test_envoy_rate_limit_documented_per_instance():
    assert re.search(r"PER ENVOY INSTANCE", ENVOY_TXT)
    assert "not per tenant" in ENVOY_TXT.lower() or "NOT per tenant" in ENVOY_TXT
    assert "MUST REJECT" in ENVOY_TXT


@needs_yaml
def test_kong_rate_limit_fails_closed_and_upstream_mtls():
    doc = yaml.safe_load(KONG_TXT)
    plugins = {p["name"]: p for p in doc["plugins"]}
    rl = plugins["rate-limiting"]["config"]
    assert rl["fault_tolerant"] is False and rl["policy"] == "redis"
    cert_ids = {c["id"] for c in doc["certificates"]}
    ca_ids = {c["id"] for c in doc["ca_certificates"]}
    for svc in doc["services"]:
        assert svc["tls_verify"] is True
        assert svc["client_certificate"] in cert_ids
        assert set(svc["ca_certificates"]) <= ca_ids and svc["ca_certificates"]


@needs_yaml
def test_kong_verifies_exp_and_aud_with_oss_plugins_only():
    doc = yaml.safe_load(KONG_TXT)
    plugins = {p["name"]: p for p in doc["plugins"]}
    assert "exp" in plugins["jwt"]["config"]["claims_to_verify"]
    assert plugins["jwt"]["config"]["maximum_expiration"] > 0
    code = "\n".join(plugins["post-function"]["config"]["access"])
    assert "aud" in code and "ocp-gateway" in code and "kong.response.exit(401" in code
    enterprise = {"openid-connect", "jwt-signer", "oauth2-introspection", "mtls-auth"}
    assert not enterprise & set(plugins)


def test_kong_text_documents_oss_choice_and_upstream_rejection():
    assert "Enterprise-only" in KONG_TXT and "MUST REJECT" in KONG_TXT
    assert "fault_tolerant: true" not in KONG_TXT


def test_aws_authorizer_ttl_and_vpc_link():
    auth = AWS["components"]["securitySchemes"]["ocp_authorizer"]["x-amazon-apigateway-authorizer"]
    assert auth["authorizerResultTtlInSeconds"] == 60
    for ops in AWS["paths"].values():
        for op in ops.values():
            i = op["x-amazon-apigateway-integration"]
            assert i["connectionType"] == "VPC_LINK"
            assert i["connectionId"] == "${stageVariables.vpc_link_id}"
            assert i["tlsConfig"]["insecureSkipVerification"] is False
    trust = AWS["x-ocp-upstream-trust"]
    assert "vpc_link_id" in trust["required_stage_variables"]
    assert "MUST reject" in trust["note"]


def test_aws_does_not_pretend_to_enforce_1mib():
    lim = AWS["x-ocp-body-limit"]
    assert lim["enforced_by_this_config"] is False
    assert "10 MB" in lim["note"]
    assert "1048576" not in json.dumps(AWS)


def test_routes_md_has_enforcement_table_matching_configs():
    assert "## What each gateway actually enforces" in ROUTES_MD
    row = next(l for l in ROUTES_MD.splitlines() if l.startswith("| Request body limit"))
    cells = [c.strip() for c in row.strip("|").split("|")]
    assert cells[1].startswith("Yes") and cells[2].startswith("Yes") and cells[3].startswith("**No**")
    for needle in ("`aud` check", "Rate limit fails closed", "Upstream mTLS", "Per Envoy instance"):
        assert needle in ROUTES_MD
    assert "request body limit 1 MiB" not in ROUTES_MD  # old blanket claim
    assert "Rate limiting per consumer" not in ROUTES_MD
