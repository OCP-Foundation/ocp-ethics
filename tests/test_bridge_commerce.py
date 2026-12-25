"""Tests for the commerce bridge."""
from datetime import datetime, timezone
from decimal import Decimal
import pytest
from _bridge_loader import load

com = load("ocp_commerce", "bridge/commerce/ocp_commerce.py")
D = Decimal
A, B = "did:a", "did:b"


def mgr(**kw):
    return com.CommerceManager(**kw)


def fund(m, agent, amount, cur="USD"):
    """Deposit and (like any real payer must) set a per-exchange maximum."""
    m.deposit(agent, amount, cur)
    m.set_max_exchange_price(agent, "1000", cur)


def terms(price="1.00", cur="USD", **kw):
    return com.PaymentTerms(price_per_exchange=D(price), currency=cur, **kw)


@pytest.mark.asyncio
@pytest.mark.parametrize("price", ["-1", "NaN", "Infinity"])
async def test_bad_amounts_rejected(price):
    m = mgr(); fund(m, A, "10")
    r = await m.process_exchange_payment(A, B, "m1", terms(price))
    assert r.status == "rejected"
    assert m.get_balance(A) == D("10") and m.get_balance(B) == 0


@pytest.mark.asyncio
async def test_non_numeric_and_self_payment_and_unknown_model():
    m = mgr(); fund(m, A, "10")
    assert (await m.process_exchange_payment(A, B, "m1", com.PaymentTerms(price_per_exchange="abc"))).status == "rejected"
    assert (await m.process_exchange_payment(A, A, "m2", terms())).status == "rejected"
    assert (await m.process_exchange_payment(A, B, "m3", terms(pricing_model="bogus"))).reason == "unknown_pricing_model"
    assert (await m.process_exchange_payment(A, B, "m4", terms(pricing_model="subscription"))).status == "rejected"
    assert m.get_balance(A) == D("10")


@pytest.mark.asyncio
async def test_replay_idempotent_no_double_charge():
    m = mgr(); fund(m, A, "10")
    r1 = await m.process_exchange_payment(A, B, "m1", terms("3"))
    r2 = await m.process_exchange_payment(A, B, "m1", terms("3"))
    assert r2 is r1 and m.get_balance(A) == D("7") and m.get_balance(B) == D("3")
    r3 = await m.process_exchange_payment(A, "did:c", "m1", terms("3"))
    assert r3.status == "rejected" and m.get_balance(A) == D("7")


@pytest.mark.asyncio
async def test_insufficient_funds():
    m = mgr(); fund(m, A, "0.50")
    r = await m.process_exchange_payment(A, B, "m1", terms("1"))
    assert r.status == "rejected" and r.reason == "insufficient_funds"
    assert m.get_balance(A) == D("0.50") and m.get_balance(B) == 0


@pytest.mark.asyncio
async def test_pending_until_settled_then_completed():
    prov = com.InMemorySettlementProvider()
    m = mgr(settlement_provider=prov); fund(m, A, "10")
    r = await m.process_exchange_payment(A, B, "m1", terms("2"))
    assert r.status == "pending"
    assert (await m.refresh_settlement(r.payment_id)).status == "pending"
    prov.confirm(r.payment_id)
    assert (await m.refresh_settlement(r.payment_id)).status == "completed"
    assert m.get_balance(A) == D("8") and m.get_balance(B) == D("2")


@pytest.mark.asyncio
async def test_failed_settlement_reverses_ledger():
    prov = com.InMemorySettlementProvider()
    m = mgr(settlement_provider=prov); fund(m, A, "10")
    r = await m.process_exchange_payment(A, B, "m1", terms("2"))
    prov.fail(r.payment_id)
    assert (await m.refresh_settlement(r.payment_id)).status == "failed"
    assert m.get_balance(A) == D("10") and m.get_balance(B) == 0


@pytest.mark.asyncio
async def test_provider_exception_reverses():
    class Bad(com.SettlementProvider):
        async def submit(self, record):
            raise RuntimeError("down")
    m = mgr(settlement_provider=Bad()); fund(m, A, "10")
    r = await m.process_exchange_payment(A, B, "m1", terms("2"))
    assert r.status == "failed" and m.get_balance(A) == D("10")


@pytest.mark.asyncio
async def test_cap_is_payer_controlled_and_calendar_month():
    now = [datetime(2026, 1, 31, 23, 0, tzinfo=timezone.utc)]
    m = mgr(clock=lambda: now[0]); fund(m, A, "100")
    # counterparty-offered cap in terms is ignored
    r = await m.process_exchange_payment(A, B, "m1", terms("6", max_monthly_spend=D("1")))
    assert r.status == "pending"
    m.set_spend_cap(A, "10", "USD")
    assert (await m.process_exchange_payment(A, B, "m2", terms("5"))).status == "rejected"  # 6+5 > 10
    assert (await m.process_exchange_payment(A, B, "m3", terms("4"))).status == "pending"   # 10 == cap
    assert (await m.process_exchange_payment(A, B, "m4", terms("0.01"))).reason == "monthly_cap_exceeded"
    now[0] = datetime(2026, 2, 1, 0, 0, tzinfo=timezone.utc)  # new calendar month
    assert (await m.process_exchange_payment(A, B, "m5", terms("10"))).status == "pending"


@pytest.mark.asyncio
async def test_currency_isolation():
    m = mgr(); fund(m, A, "5", "USD"); fund(m, A, "100", "EUR")
    m.set_spend_cap(A, "5", "USD")
    assert (await m.process_exchange_payment(A, B, "m1", terms("5", "USD"))).status == "pending"
    # USD cap/balance exhausted, but EUR is independent
    assert (await m.process_exchange_payment(A, B, "m2", terms("1", "USD"))).status == "rejected"
    assert (await m.process_exchange_payment(A, B, "m3", terms("50", "EUR"))).status == "pending"
    assert m.get_balance(A, "USD") == 0 and m.get_balance(A, "EUR") == D("50")
    assert m.get_balance(B, "EUR") == D("50") and m.get_balances(B) == {"USD": D("5"), "EUR": D("50")}
    # cannot pay a EUR price out of USD funds
    m2 = mgr(); fund(m2, A, "1000", "USD"); m2.set_max_exchange_price(A, "1000", "EUR")
    assert (await m2.process_exchange_payment(A, B, "m1", terms("1", "EUR"))).reason == "insufficient_funds"


@pytest.mark.asyncio
async def test_free_tier_recorded_in_history():
    m = mgr()
    r = await m.process_exchange_payment(A, B, "m1", com.PaymentTerms(pricing_model="free"))
    assert r.status == "completed" and r.amount == 0
    assert r in m.get_payment_history(A) and r in m.get_payment_history(B)
    assert await m.process_exchange_payment(A, B, "m1", com.PaymentTerms(pricing_model="free")) is r


@pytest.mark.asyncio
async def test_decimal_exact():
    m = mgr(); fund(m, A, "1")
    for i in range(10):
        await m.process_exchange_payment(A, B, f"m{i}", com.PaymentTerms(price_per_exchange=0.1))
    assert m.get_balance(A) == 0 and m.get_balance(B) == D("1")


def test_terms_to_dict_keeps_zero_values():
    d = com.PaymentTerms(price_per_exchange=D("0"), max_monthly_spend=D("0"), billing_agent="").to_dict()
    assert d["price_per_exchange"] == "0" and d["max_monthly_spend"] == "0"
    assert d["billing_agent"] == "" and d["currency"] == "USD"


@pytest.mark.asyncio
async def test_reversal_never_drives_payee_negative():
    prov = com.InMemorySettlementProvider()
    m = mgr(settlement_provider=prov); fund(m, A, "10")
    r = await m.process_exchange_payment(A, B, "m1", terms("4"))
    # payee spends the funds before settlement fails (as a payer it needs its own limit)
    m.set_max_exchange_price(B, "1000")
    r2 = await m.process_exchange_payment(B, "did:c", "m2", terms("4"))
    assert r2.status in ("pending", "completed")
    prov.fail(r.payment_id)
    rec = await m.refresh_settlement(r.payment_id)
    assert rec.status == "reversal_failed" and "payee_funds_spent" in rec.reason
    assert m.get_balance(B) == D("0") and m.get_balance(A) == D("6") and m.get_balance("did:c") == D("4")
    assert all(b >= 0 for b in m._balances.values())
    assert sum(m._balances.values()) == D("10")  # money conserved
    # the disputed payment still counts toward the payer's cap (funds were moved)
    m.set_spend_cap(A, "5")
    assert (await m.process_exchange_payment(A, B, "m3", terms("2"))).reason == "monthly_cap_exceeded"
    # re-funding the payee lets the reversal be retried
    m.deposit(B, "4")
    rec = await m.retry_reversal(r.payment_id)
    assert rec.status == "failed" and m.get_balance(A) == D("10") and m.get_balance(B) == D("0")
    assert all(b >= 0 for b in m._balances.values())


@pytest.mark.asyncio
async def test_payment_rejected_without_any_payer_limit():
    """The payee names the price, so a payer with no limit configured is never charged."""
    m = mgr(); m.deposit(A, "100")
    r = await m.process_exchange_payment(A, B, "m1", terms("100"))
    assert r.status == "rejected" and r.reason == "no_spend_limit_configured"
    assert m.get_balance(A) == D("100") and m.get_balance(B) == 0


@pytest.mark.asyncio
async def test_max_exchange_price_is_enforced_per_exchange():
    m = mgr(); m.deposit(A, "100"); m.set_max_exchange_price(A, "5")
    r = await m.process_exchange_payment(A, B, "m1", terms("99"))
    assert r.status == "rejected" and r.reason == "exceeds_max_exchange_price"
    assert (await m.process_exchange_payment(A, B, "m2", terms("5"))).status in ("pending", "completed")
    assert m.get_balance(A) == D("95")
    m.set_max_exchange_price(A, "0")          # removing the limit again makes paid exchanges fail closed
    assert (await m.process_exchange_payment(A, B, "m3", terms("1"))).reason == "no_spend_limit_configured"


@pytest.mark.asyncio
async def test_monthly_cap_alone_is_an_accepted_limit_and_free_needs_none():
    m = mgr(); m.deposit(A, "100"); m.set_spend_cap(A, "10")
    assert (await m.process_exchange_payment(A, B, "m1", terms("4"))).status in ("pending", "completed")
    assert (await m.process_exchange_payment(A, B, "m2", terms("90"))).reason == "monthly_cap_exceeded"
    m2 = mgr()
    assert (await m2.process_exchange_payment(A, B, "m1", terms(pricing_model="free"))).status == "completed"
