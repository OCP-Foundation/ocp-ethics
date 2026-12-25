"""JSON Schema conformance: real SDK output validates, mutated output does not.

Schemas are resolved offline through a ``referencing`` registry keyed by each
schema's ``$id`` (no network access).
"""
import asyncio
import copy
import json
import pathlib

import pytest

jsonschema = pytest.importorskip("jsonschema")
referencing = pytest.importorskip("referencing")
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

from conftest import iso_in, make_token, make_approval, make_message  # noqa: E402
from ocp.ethics import EAL, EVL, PUR, ConsentManager, EVLMode  # noqa: E402
from ocp.ethics.bias import BiasDisclosure  # noqa: E402
from ocp.ethics.compute_footprint import ComputeFootprint  # noqa: E402
from ocp.ethics.consent import ConsentToken  # noqa: E402
from ocp.ethics.constants import EVLCode  # noqa: E402
from ocp.ethics.message_ethics import EthicsMetadataBuilder  # noqa: E402
from ocp.ethics.pur import ProhibitedUsePattern  # noqa: E402
from ocp.ethics.synthetic import SyntheticContentLabeler  # noqa: E402
from ocp.ethics.transparency import TransparencyCard  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_DIR = ROOT / "schemas" / "ethics"

SCHEMAS = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMA_DIR.glob("*.schema.json")}
REGISTRY = Registry().with_resources(
    [(s["$id"], Resource.from_contents(s, default_specification=DRAFT202012)) for s in SCHEMAS.values()])

try:  # date-time / uri format assertions need these optional packages
    import rfc3339_validator  # noqa: F401
    HAVE_FORMATS = True
except ImportError:  # pragma: no cover
    HAVE_FORMATS = False
needs_formats = pytest.mark.skipif(not HAVE_FORMATS, reason="rfc3339-validator not installed")


def validator(name):
    return jsonschema.Draft202012Validator(
        SCHEMAS[name], registry=REGISTRY, format_checker=jsonschema.FormatChecker())


def valid(name, obj):
    return not list(validator(name).iter_errors(obj))


def run(coro):
    return asyncio.run(coro)


# -------------------------------------------------------------- meta checks

@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_schema_is_itself_valid_and_has_id(name):
    s = SCHEMAS[name]
    jsonschema.Draft202012Validator.check_schema(s)
    assert s["$id"].endswith("/" + name)
    assert s["additionalProperties"] is False


def test_cross_schema_ref_resolves_offline():
    tok = make_token_plain()
    meta = {"consent_tokens": [tok]}
    assert valid("ethics-metadata.schema.json", meta)
    bad = copy.deepcopy(tok)
    bad["signature"] = ""
    # failure proves the $ref was actually followed
    assert not valid("ethics-metadata.schema.json", {"consent_tokens": [bad]})


# ------------------------------------------------------------ consent token

class _Keys:
    def __init__(self):
        from conftest import TestKeys
        self.k = TestKeys()

    def sign(self, data):
        return self.k.sign(data)


def make_token_plain(**kw):
    from conftest import TestKeys
    return make_token(TestKeys(), **kw)


def test_consent_token_factory_validates():
    assert valid("consent-token.schema.json", make_token_plain())


def test_consent_token_all_optional_fields_validate():
    from conftest import TestKeys
    keys = TestKeys()
    t = ConsentToken(token_id="ct-full", scope="healthcare.oncology", basis="patient_consent",
                     reference="IRB-1", issued_at=iso_in(minutes=-1), expires_at=iso_in(days=1),
                     issuer="did:ocp:testnet:issuer", subject_count=10, anonymization_method="k-anon",
                     k_value=5, geographic_scope="EU", revocable=False,
                     revocation_endpoint="https://example.org/revoke", subject="did:ocp:testnet:patient",
                     audience="did:ocp:testnet:agent-recv01")
    t.signature = keys.sign(t.signing_bytes())
    d = t.to_dict()
    assert d["k_value"] == 5 and d["audience"] and d["subject"]
    assert valid("consent-token.schema.json", d)


def test_consent_manager_issued_token_validates():
    from conftest import TestKeys
    keys = TestKeys()
    mgr = ConsentManager(verifier=keys.consent_verifier)
    t = mgr.issue(scope="finance", basis="regulatory_mandate", reference="r",
                  expires_at=iso_in(days=2), issuer="did:ocp:testnet:iss", signer=keys.sign, k_value=3)
    assert valid("consent-token.schema.json", t.to_dict())


@pytest.mark.parametrize("mutate", [
    lambda t: t.pop("signature"),
    lambda t: t.update(signature=""),
    lambda t: t.update(scope=""),
    lambda t: t.update(token_id="x-123"),
    lambda t: t.update(basis="because"),
    lambda t: t.update(issuer="did:web:example.org"),
    lambda t: t.update(k_value=0),
    lambda t: t.update(k_value="5"),
    lambda t: t.update(subject_count=-1),
    lambda t: t.update(audience=""),
    lambda t: t.update(unexpected="field"),
    lambda t: t.pop("expires_at"),
])
def test_consent_token_mutations_rejected(mutate):
    t = make_token_plain()
    mutate(t)
    assert not valid("consent-token.schema.json", t)


@needs_formats
def test_consent_token_bad_datetime_rejected():
    t = make_token_plain()
    t["expires_at"] = "tomorrow"
    assert not valid("consent-token.schema.json", t)


# ---------------------------------------------------------------------- EAL

def _real_eal_entries(signed=True):
    from conftest import TestKeys, make_message
    keys = TestKeys()
    eal = EAL(node_id="did:ocp:testnet:node-1", signer=keys.sign if signed else None,
              verifier=keys.verify if signed else None,
              insecure_allow_unsigned=not signed)
    pur = PUR()
    pur.load_defaults()
    cm = ConsentManager(verifier=keys.consent_verifier)
    evl = EVL(pur=pur, eal=eal, consent_mgr=cm, mode=EVLMode.minimal())

    async def go():
        ok = make_message(tags=["general"], msg_id="msg-ok-1")
        no_consent = make_message(tags=["healthcare"], msg_id="msg-hc-1")
        tok = make_token(keys)
        with_consent = make_message(tags=["healthcare"], msg_id="msg-hc-2",
                                    ethics={"consent_tokens": [tok]})
        await evl.validate(ok)
        await evl.validate(no_consent)
        await evl.validate(with_consent)
        await evl.validate({"message_id": "x"})  # malformed -> EVL-014
        assert await eal.verify_chain()
        return [e.to_dict() for e in eal._chain]
    return run(go())


def test_real_eal_entries_validate():
    entries = _real_eal_entries()
    assert len(entries) == 4
    codes = {e.get("evl_code") for e in entries}
    assert {"EVL-007", "EVL-014"} <= codes or {"EVL-003", "EVL-014"} <= codes
    for e in entries:
        assert valid("eal-entry.schema.json", e), e


def test_unsigned_real_eal_entry_is_schema_invalid():
    entries = _real_eal_entries(signed=False)
    assert all("signature" not in e for e in entries)
    assert not any(valid("eal-entry.schema.json", e) for e in entries)


def test_eal_vectors_conform_modulo_signature():
    vec = json.loads((ROOT / "sdk" / "test-vectors" / "eal_vectors.json").read_text(encoding="utf-8"))
    for v in vec["entry_vectors"]:
        # vectors may carry nulls that the canonical form prunes before hashing
        e = {k: x for k, x in v["entry"].items() if x is not None}
        e.setdefault("signature", "00")
        errs = list(validator("eal-entry.schema.json").iter_errors(e))
        assert not errs, (v["name"], [x.message for x in errs])


@pytest.mark.parametrize("mutate", [
    lambda e: e.update(signature=""),
    lambda e: e.pop("signature"),
    lambda e: e.update(prev_hash="abc"),
    lambda e: e.update(prev_hash="G" * 64),
    lambda e: e.update(prev_hash="A" * 64),   # upper-case hex is not canonical
    lambda e: e.update(timestamp="2026-11-05T12:00:00Z"),            # no millis
    lambda e: e.update(timestamp="2026-11-05T12:00:00.000+00:00"),    # not Z
    lambda e: e.update(timestamp="2026-11-05T12:00:00.000000Z"),      # micros
    lambda e: e.update(evl_code="EVL-7"),
    lambda e: e.update(evl_code="EVL-101"),
    lambda e: e.update(evl_result="MAYBE"),
    lambda e: e.update(eal_id="x-1"),
    lambda e: e.update(evl_checks_performed="consent"),
    lambda e: e.update(extra_member=1),
])
def test_eal_entry_mutations_rejected(mutate):
    e = copy.deepcopy(_real_eal_entries()[1])
    mutate(e)
    assert not valid("eal-entry.schema.json", e)


@pytest.mark.parametrize("n", range(1, 16))
def test_eal_accepts_every_evl_code(n):
    e = copy.deepcopy(_real_eal_entries()[1])
    e["evl_code"] = f"EVL-{n:03d}"
    assert f"EVL-{n:03d}" in {c.value for c in EVLCode}
    assert valid("eal-entry.schema.json", e)


def test_eal_schema_covers_exactly_the_entry_fields():
    from ocp.ethics.eal import ENTRY_FIELDS
    assert set(SCHEMAS["eal-entry.schema.json"]["properties"]) == set(ENTRY_FIELDS)


# --------------------------------------------------------- transparency card

def test_transparency_card_minimal_validates():
    d = TransparencyCard.minimal("did:ocp:testnet:agent-1").to_dict()
    assert valid("transparency-card.schema.json", d)


def test_transparency_card_full_validates():
    c = TransparencyCard(
        agent_id="did:ocp:testnet:agent-2", model_family="fam", model_version="1.0",
        training_data_summary={"sources": ["a"], "temporal_range": "2020-2024",
                               "geographic_coverage": ["EU"], "known_gaps": ["x"], "consent_basis": "licence"},
        known_limitations=["l"], bias_test_results={"gender": {"gap": "1"}},
        intended_use_cases=["u"], out_of_scope_uses=["o"],
        compute_footprint_estimate={"kwh": "1"}, ocp_source_ratio=0.25)
    assert valid("transparency-card.schema.json", json.loads(c.to_json()))


@pytest.mark.parametrize("mutate", [
    lambda c: c.update(agent_id="agent-1"),
    lambda c: c.update(model_family=""),
    lambda c: c.update(known_limitations=[]),
    lambda c: c.update(intended_use_cases=[]),
    lambda c: c.update(training_data_summary={}),
    lambda c: c.update(ocp_source_ratio=1.5),
    lambda c: c.update(ocp_source_ratio=-0.1),
    lambda c: c.pop("model_family"),
    lambda c: c.update(surprise=True),
])
def test_transparency_card_mutations_rejected(mutate):
    d = TransparencyCard.minimal("did:ocp:testnet:agent-1").to_dict()
    mutate(d)
    assert not valid("transparency-card.schema.json", d)


# ---------------------------------------------------------------- PUR entry

def _pur_dict(keys, **kw):
    p = ProhibitedUsePattern(
        pur_id="pur-101", version=2, category="test", evl_code=EVLCode.EVL_003,
        description="d", pattern={"type": "domain_without_consent", "domains": ["healthcare"]},
        severity="warn", remediation=None, issued_by="did:ocp:testnet:eab", **kw)
    p.signature = keys.sign(p.signing_bytes())
    d = {"pur_id": p.pur_id, "version": p.version, "category": p.category,
         "evl_code": p.evl_code.value, "description": p.description, "pattern": p.pattern,
         "severity": p.severity, "issued_by": p.issued_by, "signature": p.signature}
    return d, p


def test_pur_entry_validates_and_installs():
    from conftest import TestKeys
    keys = TestKeys()
    d, p = _pur_dict(keys)
    assert valid("pur-entry.schema.json", d)
    pur = PUR(verifier=keys.pur_verifier)
    assert pur.update(p) is True


def test_default_pur_patterns_are_unsigned_and_schema_invalid():
    """Built-in defaults carry no signature/issuer: they are local config, not
    distributable registry entries, and the schema says so."""
    pur = PUR()
    pur.load_defaults()
    for p in pur._patterns.values():
        d = {"pur_id": p.pur_id, "version": p.version, "category": p.category,
             "evl_code": p.evl_code.value, "pattern": p.pattern, "severity": p.severity,
             "issued_by": p.issued_by, "signature": p.signature}
        assert not valid("pur-entry.schema.json", d)
        # ... but with a signature and issuer they are well-formed
        d.update(issued_by="did:ocp:testnet:eab", signature="ab")
        assert valid("pur-entry.schema.json", d), p.pur_id


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(signature=""),
    lambda d: d.update(issued_by=""),
    lambda d: d.update(evl_code="EVL-1"),
    lambda d: d.update(severity="fatal"),
    lambda d: d.update(version=0),
    lambda d: d["pattern"].update(type="nonsense"),
    lambda d: d.update(pur_id="x-1"),
    lambda d: d.update(extra=1),
])
def test_pur_entry_mutations_rejected(mutate):
    from conftest import TestKeys
    d, _ = _pur_dict(TestKeys())
    mutate(d)
    assert not valid("pur-entry.schema.json", d)


# ----------------------------------------------------------- ethics metadata

def test_ethics_metadata_builder_output_validates():
    from conftest import TestKeys
    keys = TestKeys()
    b = EthicsMetadataBuilder()
    syn = SyntheticContentLabeler().create_label("did:ocp:testnet:gen-1", "diffusion", watermark=True)
    eth = b.build(
        risk_tier="high",
        consent_tokens=[make_token(keys)],
        bias_disclosure=BiasDisclosure(known_biases=["sampling"], residual_risk="low").to_dict(),
        human_approval=make_approval(keys, make_message(msg_type="task_request")),
        compute_footprint=b.build_compute_footprint(flops=1e9, energy_kwh=0.5, carbon_gco2e=2.0, region="eu"),
        synthetic_content=syn.to_dict(),
        dual_use_assessment="dual_use_aware",
        psychological_profile_consent={"granted": True},
        cognitive_data_classification=False,
        evl_result={"status": "PASS", "checks_performed": ["prohibited_use_scan"],
                    "timestamp": "2026-11-05T12:00:00.000Z"})
    errs = [e.message for e in validator("ethics-metadata.schema.json").iter_errors(eth)]
    assert not errs, errs


def test_compute_footprint_dataclass_validates():
    fp = ComputeFootprint(flops_estimated=1.0, energy_kwh=2.0, carbon_gco2e=3.0, datacenter_region="eu").to_dict()
    assert valid("ethics-metadata.schema.json", {"compute_footprint": fp})


def test_real_evl_result_dict_validates_in_metadata():
    from conftest import TestKeys, make_message
    keys = TestKeys()
    pur = PUR()
    pur.load_defaults()
    evl = EVL(pur=pur, eal=EAL(node_id="did:ocp:testnet:n", insecure_allow_unsigned=True), consent_mgr=ConsentManager(verifier=keys.consent_verifier),
              mode=EVLMode.minimal())
    ok = run(evl.validate(make_message(tags=["general"])))
    rej = run(evl.validate(make_message(tags=["healthcare"], msg_id="msg-x-2")))
    for r in (ok, rej):
        assert valid("ethics-metadata.schema.json", {"evl_result": r.to_dict()}), r.to_dict()


def test_message_ethics_of_a_message_the_evl_accepts_validates():
    from conftest import TestKeys
    eth = {"risk_tier": "limited", "consent_subject": "did:ocp:testnet:patient",
           "consent_tokens": [make_token(TestKeys(), subject="did:ocp:testnet:patient")]}
    assert valid("ethics-metadata.schema.json", eth)


@pytest.mark.parametrize("eth", [
    {"risk_tier": "extreme"},
    {"bias_disclosure": {"residual_risk": "low"}},                                  # known_biases missing
    {"bias_disclosure": {"known_biases": [], "residual_risk": "low"}},               # empty
    {"bias_disclosure": {"known_biases": ["a"]}},                                    # residual_risk missing
    {"bias_disclosure": {"known_biases": ["a"], "residual_risk": "severe"}},
    {"human_approval": {"approver_id": "op", "approved_at": "2026-11-05T12:00:00.000Z", "method": "mfa"}},
    {"human_approval": {"approver_id": "op", "approved_at": "2026-11-05T12:00:00.000Z", "method": "mfa", "signature": ""}},
    {"synthetic_content": {"is_synthetic": True, "generation_method": "m",
                           "generating_agent": "agent-1", "generated_at": "2026-11-05T12:00:00.000Z"}},
    {"synthetic_content": {"is_synthetic": True, "generation_method": "m",
                           "generating_agent": "did:ocp:x:y"}},                     # generated_at missing
    {"dual_use_assessment": "maybe"},
    {"evl_result": {"status": "PASS", "checks_performed": []}},                     # timestamp missing
    {"evl_result": {"status": "PASS", "checks_performed": [], "timestamp": "2026-11-05T12:00:00Z"}},
    {"unknown_member": 1},
    {"consent_tokens": [{"token_id": "ct-1"}]},
    {"compute_footprint": {"energy_kwh": -1}},
])
def test_ethics_metadata_mutations_rejected(eth):
    assert not valid("ethics-metadata.schema.json", eth)
