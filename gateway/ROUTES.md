# OCP gateway route manifest

Single source of truth for the Envoy, Kong and AWS API Gateway configurations in
this directory. All three expose **exactly** these routes (exact-path match, no
prefix matching, no other methods) and map them to the same upstream services
and ports. `tests/test_gateway_configs.py` checks every config against the table
below, so update both together.

Port mapping follows the SDK default `registry_url = http://localhost:8422/ocp/v1`
(`sdk/python/ocp/ethics/config.py`): the registry/ethics service listens on **8422**,
the message/bond node listens on **8420**. Between gateway and upstream the
connection is TLS (`https`); the plaintext `localhost` URL is only the SDK's
local-development default.

## Public listener

| Gateway | Listener |
|---------|----------|
| Envoy   | `:8443` TLS (downstream TLS context) |
| Kong    | `:8443 ssl` (`proxy_listen`) |
| AWS API Gateway | HTTPS only (managed, custom domain) |

## Services

| Service | Upstream host | Port |
|---------|---------------|------|
| ocp-node | `ocp-node` (AWS: `${stageVariables.ocp_node_host}`) | 8420 |
| ocp-registry | `ocp-registry` (AWS: `${stageVariables.ocp_registry_host}`) | 8422 |

## Routes (allow-list)

| Method | Path | Service | Port |
|--------|------|---------|------|
| POST | /ocp/v1/messages | ocp-node | 8420 |
| POST | /ocp/v1/bonds | ocp-node | 8420 |
| POST | /ocp/v1/registry/discover | ocp-registry | 8422 |
| GET | /ocp/v1/ethics/status | ocp-registry | 8422 |

## Common behaviour

* Authentication required on every route (Envoy `jwt_authn`, Kong `jwt` + `acl`,
  AWS Lambda authorizer + API key / usage plan).
* Gateway strips any client-supplied `X-OCP-Gateway` and `X-OCP-Tenant-ID`, then
  sets `X-OCP-Gateway` to the gateway name and `X-OCP-Tenant-ID` from the
  authenticated token/consumer claim.
* Upstream timeout 30 s (AWS: 29 s, the API Gateway integration maximum).
* CORS (Envoy: not configured; Kong: explicit origin `https://app.example.org`
  placeholder, never `*`; AWS: not configured in this file).

## What each gateway actually enforces

This table is checked by `tests/test_gateway_configs.py`. "No" means the
config does not do it; do not assume it is covered elsewhere.

| Control | Envoy | Kong (OSS) | AWS API Gateway |
|---------|-------|------------|-----------------|
| Request body limit 1 MiB | Yes (`buffer` filter, 413) | Yes (`request-size-limiting`, 1 MB) | **No**: 10 MB hard limit, not configurable; enforce 1 MiB in the upstream (see `x-ocp-body-limit`) |
| Token authentication | `jwt_authn` (signature via JWKS, issuer) | `jwt` + `acl` | Lambda authorizer + API key |
| `exp` required | Yes (`require_expiration`, needs a recent Envoy), skew 30 s | Yes (`claims_to_verify: exp`, `maximum_expiration` 1 h); no skew setting | Only if the authorizer Lambda checks it (not in this file) |
| `aud` check | Yes (`audiences: ocp-gateway`) | Yes, via OSS `post-function` Lua (needs `untrusted_lua_sandbox_requires`); OSS `jwt` has no aud option | Only if the authorizer Lambda checks it (not in this file) |
| Rate limit | Per Envoy instance, one shared bucket, **not** per tenant, not shared across replicas | Per consumer (tenant), shared via Redis | Per API key through the usage plan / stage throttling (applied outside import) |
| Rate limit fails closed | n/a (in-process, no external store) | Yes (`fault_tolerant: false`: Redis outage rejects requests) | Managed by AWS |
| Upstream mTLS / private path | Client certificate on the node and registry clusters, upstream verified (CA + SAN) | `client_certificate` + `ca_certificates` + `tls_verify` on both services | VPC link private integration + stage client certificate (documented; certificate is attached to the stage out of band) |
| TLS to IdP verified (JWKS) | Yes (CA + SAN) | n/a (public key configured on the consumer) | n/a (Lambda) |
| Authorizer cache | n/a | n/a | 60 s TTL: revocation can lag by up to 60 s |

## Values to supply at deploy time

The three configs are templates. They contain no secrets, and `example.org` is a
reserved domain that can never resolve to a real server. Supply these before deploying:

| Value | Where it appears | How to supply it |
|---|---|---|
| Identity provider issuer, `https://idp.example.org/` | Envoy: `jwt_authn` issuer, JWKS `uri`, `jwks` cluster address / SNI / SAN. Kong: the consumer's `jwt_secrets.key` | Your IdP. It must equal the token's `iss` claim. |
| Public gateway host, `gateway.ocp.example.org` | Envoy virtual host `domains` | Your public DNS name for the gateway. |
| Web-app origin, `https://app.example.org` | Kong CORS `origins` | Your front-end origin(s). Keep it explicit: no wildcard. |
| Internal service names `ocp-node` (8420), `ocp-registry` (8422), `redis` | Envoy clusters, Kong services and rate-limit store | Your internal DNS names, if they differ. |
| Gateway listener TLS certificate and key | Envoy `/etc/envoy/tls/tls.crt` and `tls.key`. Kong `ssl_cert` and `ssl_cert_key` in `kong.conf` | Mount from your secret store. Never commit them. |
| Gateway-to-upstream mTLS client certificate and key | Envoy: `/etc/envoy/upstream-tls/client.crt` and `client.key`. Kong: environment variables `OCP_GATEWAY_CLIENT_CERT` and `OCP_GATEWAY_CLIENT_KEY`, referenced as `{vault://env/ocp-gateway-client-cert}` and `{vault://env/ocp-gateway-client-key}`. AWS: the stage client certificate and the VPC link | Mount files or set variables from your secret store. Never commit them. |
| Upstream CA certificate (public) | Kong `ca_certificates` (inline PEM, `REPLACE_WITH_UPSTREAM_CA_CERT`). Envoy uses the system CA bundle path | Paste your CA's public certificate. |
| Identity provider public key (public) | Kong consumer `rsa_public_key` (inline PEM, `REPLACE_WITH_IDP_PUBLIC_KEY`) | Paste the IdP's public signing key. |
| AWS stage variables `ocp_node_host`, `ocp_registry_host`, `vpc_link_id` | `aws/api-gateway.json` | Set on the API Gateway stage. |

Private keys must never be committed to this repository. The two remaining inline
`REPLACE_WITH_` blocks in `kong.yml` hold **public** material (a CA certificate and a
public key), which is safe to store in a config once you have the real values.

Kong's `{vault://env/...}` reference pattern for the certificate `cert` and `key`
fields comes from Kong's own documentation
([how to import a certificate from environment variables](https://developer.konghq.com/support/how-to-import-certificate-object-from-environment-variables-to-kong-by-using-secret-management-function/),
[environment variable vault](https://developer.konghq.com/gateway/entities/vault/environment-variable/)).
Those pages do not state which Kong editions or versions support it, or confirm
that `ca_certificates.cert` and `rsa_public_key` accept references, which is why those
two stay inline. Verify with `kong config parse kong.yml` and `kong vault get`.

## Upstream requirements (not enforceable from these files)

`X-OCP-Tenant-ID` is only trustworthy if the upstream can tell the request came
from the gateway. Upstream services (ocp-node, ocp-registry) **must**:

1. require and verify the gateway's mTLS client certificate (or, on AWS, accept
   traffic only through the VPC link and verify the stage client certificate);
2. **reject** any request that lacks it or lacks `X-OCP-Tenant-ID`;
3. enforce the 1 MiB body limit themselves (the only enforcement point on AWS).

## Minimum product versions and uncertainty

None of these configs has been loaded into a real gateway; the notes below are
from documentation recall and must be verified against your deployed versions.

* **Envoy:** `JwtProvider.require_expiration` is a relatively recent field of the
  `jwt_authn` filter. If your Envoy rejects the config as an unknown field,
  upgrade Envoy (the exact first version is not verified here) or enforce `exp`
  in the IdP/upstream. Check with `envoy --mode validate -c envoy.yaml`.
* **Kong:** the nested `redis` record in `rate-limiting` (`redis.host`,
  `redis.ssl`, ...) needs Kong 3.6 or newer (older versions use flat
  `redis_host` fields; not verified here). `header_name` is ignored with
  `limit_by: consumer` and is not set; Kong emits its own
  `X-RateLimit-*-Minute` headers, which the CORS `exposed_headers` list names.
  Check with `kong config parse kong.yml`.
* **AWS:** the authorizer Lambda and VPC link are referenced but not provided.
