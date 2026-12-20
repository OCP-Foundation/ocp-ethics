"""Consent token negative tests."""
import pytest

from ocp.ethics.consent import ConsentManager, ConsentToken
from conftest import make_token, iso_in

AUD = "did:ocp:testnet:agent-recv01"


@pytest.fixture
def mgr(keys):
    return ConsentManager(verifier=keys.consent_verifier)


@pytest.mark.asyncio
async def test_valid_token(mgr, keys):
    assert await mgr.validate_for_domain([make_token(keys)], "healthcare.oncology", audience=AUD)


@pytest.mark.asyncio
async def test_no_verifier_fails_closed(keys):
    m = ConsentManager()
    assert not await m.validate_for_domain([make_token(keys)], "healthcare", audience=AUD)
    assert m.is_operational is False


@pytest.mark.asyncio
async def test_insecure_flag_allows_unsigned(keys):
    m = ConsentManager(insecure_allow_unsigned=True)
    t = make_token(keys)
    assert await m.validate_for_domain([t], "healthcare", audience=AUD)


@pytest.mark.asyncio
async def test_forged_token_rejected(mgr, keys):
    t = make_token(keys)
    t["signature"] = "00" * 64
    assert not await mgr.validate_for_domain([t], "healthcare", audience=AUD)
    t2 = make_token(keys)
    t2["scope"] = "legal"          # scope changed after signing
    assert not await mgr.validate_for_domain([t2], "legal", audience=AUD)
    other = type(keys)()
    t3 = make_token(other)         # signed with a different key
    assert not await mgr.validate_for_domain([t3], "healthcare", audience=AUD)


@pytest.mark.asyncio
async def test_expired_token_rejected(mgr, keys):
    t = make_token(keys, expires_at=iso_in(seconds=-1))
    assert not await mgr.validate_for_domain([t], "healthcare", audience=AUD)


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["", "not-a-date", "2099-01-01", "2099-01-01T00:00:00",
                                 "99999", None, 12345, "2099-13-45T00:00:00Z"])
async def test_malformed_expiry_rejected(mgr, keys, bad):
    t = make_token(keys)
    t["expires_at"] = bad
    assert not await mgr.validate_for_domain([t], "healthcare", audience=AUD)


def test_expiry_parses_z_and_offsets():
    t = ConsentToken(expires_at="2999-01-01T00:00:00Z")
    assert not t.is_expired()
    assert ConsentToken(expires_at="2000-01-01T00:00:00+02:00").is_expired()
    assert ConsentToken(expires_at="garbage").is_expired()
    assert ConsentToken(expires_at="").is_expired()          # missing = expired (fail closed)
    assert ConsentToken(expires_at="2999-01-01T00:00:00").is_expired()   # naive = invalid


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["token_id", "issuer", "signature", "expires_at", "scope"])
async def test_missing_required_fields_rejected(mgr, keys, field):
    t = make_token(keys)
    t[field] = ""
    assert not await mgr.validate_for_domain([t], "healthcare", audience=AUD)
    del t[field]
    assert not await mgr.validate_for_domain([t], "healthcare", audience=AUD)


@pytest.mark.asyncio
async def test_scope_matching_rules(mgr, keys):
    # broader scope covers children, via dot boundary
    assert await mgr.validate_for_domain([make_token(keys, scope="healthcare")], "healthcare.imaging", audience=AUD)
    # NO reverse prefix: a narrow token does not cover the parent domain
    assert not await mgr.validate_for_domain([make_token(keys, scope="healthcare.oncology")], "healthcare", audience=AUD)
    # no raw string-prefix confusion
    assert not await mgr.validate_for_domain([make_token(keys, scope="health")], "healthcare", audience=AUD)
    assert not await mgr.validate_for_domain([make_token(keys, scope="healthcare")], "healthcarex", audience=AUD)
    # empty scope / empty domain never match
    assert not await mgr.validate_for_domain([make_token(keys, scope="")], "healthcare", audience=AUD)
    assert not await mgr.validate_for_domain([make_token(keys, scope="healthcare")], "", audience=AUD)
    assert not ConsentToken(scope="").covers_domain("healthcare")
    assert not ConsentToken(scope="healthcare").covers_domain("")


@pytest.mark.asyncio
async def test_revoke_by_id_and_content_hash(mgr, keys):
    t = make_token(keys)
    assert await mgr.validate_for_domain([t], "healthcare", audience=AUD)
    mgr.revoke_token(t)
    assert not await mgr.validate_for_domain([t], "healthcare", audience=AUD)
    # a copy presented with a different token_id but same signed content: id mismatch breaks
    # signature, so it is rejected by the verifier; the content hash is revoked as well.
    t2 = dict(t, token_id="ct-other")
    assert not await mgr.validate_for_domain([t2], "healthcare", audience=AUD)
    assert ConsentToken.from_dict(t).content_hash() in mgr._revoked_hashes


@pytest.mark.asyncio
async def test_revoke_issued_token_by_id_also_revokes_hash(keys):
    m = ConsentManager(verifier=keys.consent_verifier)
    tok = m.issue("healthcare", "irb_approval", "IRB-1", iso_in(days=1), "did:x:issuer",
                  signer=keys.sign, audience=AUD)
    d = tok.to_dict()
    assert await m.validate_for_domain([d], "healthcare", audience=AUD)
    m.revoke(tok.token_id)
    assert m.is_revoked(tok.token_id)
    assert tok.content_hash() in m._revoked_hashes
    assert not await m.validate_for_domain([d], "healthcare", audience=AUD)


@pytest.mark.asyncio
async def test_audience_and_subject_binding(mgr, keys):
    A, B = "did:ocp:testnet:agent-A", "did:ocp:testnet:agent-B"
    t = make_token(keys, audience=A, subject="patient-1")
    assert await mgr.validate_for_domain([t], "healthcare", audience=A, subject="patient-1")
    assert not await mgr.validate_for_domain([t], "healthcare", audience=B, subject="patient-1")
    assert not await mgr.validate_for_domain([t], "healthcare", audience=A, subject="patient-2")
    unbound = make_token(keys, audience=None)
    # an unbound token is valid for any caller (expected values are simply not enforced)
    assert await mgr.validate_for_domain([unbound], "healthcare", audience=A)
    assert await mgr.validate_for_domain([unbound], "healthcare")
    # binding fields are signed: altering the audience breaks the signature
    t["audience"] = B
    assert not await mgr.validate_for_domain([t], "healthcare", audience=B, subject="patient-1")


@pytest.mark.asyncio
async def test_bound_token_requires_caller_expectation(mgr, keys):
    """A token bound to X must FAIL when the caller supplies no expected value."""
    A = "did:ocp:testnet:agent-A"
    aud_only = make_token(keys, audience=A)
    assert await mgr.validate_for_domain([aud_only], "healthcare", audience=A)
    assert not await mgr.validate_for_domain([aud_only], "healthcare")
    assert not await mgr.validate_for_domain([aud_only], "healthcare", audience=None)
    subj_only = make_token(keys, audience=None, subject="patient-1")
    assert await mgr.validate_for_domain([subj_only], "healthcare", subject="patient-1")
    assert not await mgr.validate_for_domain([subj_only], "healthcare")
    assert not await mgr.validate_for_domain([subj_only], "healthcare", audience=A)
    both = make_token(keys, audience=A, subject="patient-1")
    assert not await mgr.validate_for_domain([both], "healthcare", audience=A)
    assert not await mgr.validate_for_domain([both], "healthcare", subject="patient-1")
    assert await mgr.validate_for_domain([both], "healthcare", audience=A, subject="patient-1")


@pytest.mark.asyncio
@pytest.mark.parametrize("junk", [None, "token", 42, ["a"], [None], [1, "x"], {"a": 1}, [{}]])
async def test_junk_input_is_invalid_not_exception(mgr, junk):
    assert await mgr.validate_for_domain(junk, "healthcare") is False
    assert await mgr.validate_token(junk, "healthcare") is False


@pytest.mark.asyncio
async def test_wrong_field_types_rejected(mgr, keys):
    for k, v in [("issuer", 5), ("signature", ["x"]), ("scope", {"a": 1}),
                 ("k_value", "ten"), ("subject_count", True), ("revocable", "yes"),
                 ("basis", "made_up_basis")]:
        t = make_token(keys)
        t[k] = v
        assert not await mgr.validate_for_domain([t], "healthcare"), k


@pytest.mark.asyncio
async def test_verifier_and_revocation_checker_exceptions_fail_closed(keys):
    async def boom(*_):
        raise RuntimeError("x")
    t = make_token(keys)
    assert not await ConsentManager(verifier=boom).validate_for_domain([t], "healthcare", audience=AUD)
    m = ConsentManager(verifier=keys.consent_verifier, revocation_checker=boom)
    assert not await m.validate_for_domain([t], "healthcare", audience=AUD)


@pytest.mark.asyncio
async def test_revocation_checker_revokes(keys):
    async def revoked(token):
        return True
    m = ConsentManager(verifier=keys.consent_verifier, revocation_checker=revoked)
    t = make_token(keys)
    assert not await m.validate_for_domain([t], "healthcare", audience=AUD)
    assert m.is_revoked(t["token_id"])


def test_k_value_in_to_dict():
    assert ConsentToken(k_value=50).to_dict()["k_value"] == 50
    assert "k_value" not in ConsentToken().to_dict()


def test_issue_validates_inputs(keys):
    m = ConsentManager(verifier=keys.consent_verifier)
    with pytest.raises(ValueError):
        m.issue("healthcare", "nonsense", "r", iso_in(days=1), "i")
    with pytest.raises(ValueError):
        m.issue("healthcare", "irb_approval", "r", "tomorrow", "i")
    with pytest.raises(ValueError):
        m.issue("", "irb_approval", "r", iso_in(days=1), "i")
