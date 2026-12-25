"""
OCP Commerce Protocol Integration - Agent-to-agent payments.
Enhancement #19: Knowledge exchange with payment in one transaction.

Properties:
  * Money is Decimal; negative / non-finite amounts, self-payment and unknown
    pricing models are rejected.
  * Idempotent on message_id: replaying a message returns the original record
    and never charges twice.
  * Ledger keeps per-(agent, currency) balances; a payment debits the payer and
    credits the payee in one step (no cross-currency arithmetic, no overdraft).
  * Spend limits are controlled by the PAYER, never by counterparty-supplied terms.
    A paid exchange is REJECTED (``no_spend_limit_configured``) unless the payer has set a
    per-exchange maximum (``set_max_exchange_price``) or a monthly cap (``set_spend_cap``)
    in that currency: the payee names the price, so without a payer limit a payee could
    charge the payer's whole balance in one exchange. The per-exchange maximum is checked
    on every payment; the monthly cap is evaluated over the real calendar month (UTC).
  * A paid exchange is ``pending`` until a SettlementProvider confirms it. The
    default provider is an explicit in-memory *test* provider that stays
    pending until ``confirm()`` is called. A failed settlement reverses the
    ledger transfer, unless the payee already spent the funds: then the payment is
    marked ``reversal_failed`` (disputed) and no balance goes negative.
"""
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation

KNOWN_PRICING_MODELS = ("per_exchange", "free")
# Recognised but not billable per exchange by this bridge: rejected explicitly.
UNSUPPORTED_PRICING_MODELS = ("subscription",)


def to_decimal(value, field_name: str = "amount") -> Decimal:
    """Convert to a finite Decimal. Floats go through str() to avoid binary artefacts."""
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be numeric")
    try:
        d = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError):
        raise ValueError(f"{field_name} must be numeric")
    if not d.is_finite():
        raise ValueError(f"{field_name} must be finite")
    return d


@dataclass
class PaymentTerms:
    """Payment terms attached to OCP bond permissions (counterparty supplied: untrusted)."""
    pricing_model: str = "per_exchange"  # per_exchange, free (subscription is rejected)
    price_per_exchange: Decimal = Decimal("0")
    currency: str = "USD"
    settlement_protocol: str = "stripe_mpp"  # stripe_mpp, acp, ucp, manual
    billing_agent: str = ""
    max_monthly_spend: Decimal = Decimal("0")  # informational only; NOT enforced (payer controls the cap)

    def __post_init__(self):
        # Coerce when possible; invalid values are caught again at processing time.
        for name in ("price_per_exchange", "max_monthly_spend"):
            v = getattr(self, name)
            if not isinstance(v, Decimal):
                try:
                    setattr(self, name, to_decimal(v, name))
                except ValueError:
                    pass

    def to_dict(self):
        """Serialise every field; zero / empty values are kept (they are meaningful)."""
        out = {}
        for k, v in self.__dict__.items():
            out[k] = str(v) if isinstance(v, Decimal) else v
        return out


@dataclass
class PaymentRecord:
    """Record of a payment for a knowledge exchange."""
    payment_id: str = ""
    payer: str = ""
    payee: str = ""
    amount: Decimal = Decimal("0")
    currency: str = "USD"
    message_id: str = ""
    settlement_protocol: str = ""
    status: str = "pending"  # pending, completed, failed, rejected, refunded, reversal_failed (funds not recoverable: disputed)
    timestamp: str = ""
    reason: str = ""

    def __post_init__(self):
        if not self.payment_id: self.payment_id = f"pay-{uuid.uuid4()}"
        if not self.timestamp: self.timestamp = datetime.now(timezone.utc).isoformat()

    def to_dict(self):
        return {k: (str(v) if isinstance(v, Decimal) else v) for k, v in self.__dict__.items()}


class SettlementProvider:
    """Interface. ``submit`` starts settlement, ``status`` reports pending/completed/failed."""

    async def submit(self, record: PaymentRecord) -> str:
        raise NotImplementedError

    async def status(self, payment_id: str) -> str:
        raise NotImplementedError


class InMemorySettlementProvider(SettlementProvider):
    """EXPLICIT TEST PROVIDER - moves no real money. Stays pending until confirm()/fail() is called
    (or completes immediately if constructed with auto_confirm=True, for tests only)."""

    is_test_provider = True

    def __init__(self, auto_confirm: bool = False):
        self.auto_confirm = auto_confirm
        self._status: dict[str, str] = {}

    async def submit(self, record: PaymentRecord) -> str:
        self._status[record.payment_id] = "completed" if self.auto_confirm else "pending"
        return self._status[record.payment_id]

    async def status(self, payment_id: str) -> str:
        return self._status.get(payment_id, "failed")

    def confirm(self, payment_id: str):
        self._status[payment_id] = "completed"

    def fail(self, payment_id: str):
        self._status[payment_id] = "failed"


class CommerceManager:
    """
    Manages payments for OCP knowledge exchanges.

    Usage:
        commerce = CommerceManager()
        commerce.deposit(sender, "10.00", "USD")
        commerce.set_spend_cap(sender, "5.00", "USD")        # payer-controlled
        terms = PaymentTerms(price_per_exchange=Decimal("0.01"), currency="USD")
        payment = await commerce.process_exchange_payment(sender, receiver, message_id, terms)
        await commerce.refresh_settlement(payment.payment_id)  # completes once provider confirms
    """

    def __init__(self, settlement_provider: SettlementProvider = None, clock=None):
        self.settlement_provider = settlement_provider or InMemorySettlementProvider()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._payments: dict[str, PaymentRecord] = {}
        self._by_message: dict[str, str] = {}
        self._balances: dict[tuple[str, str], Decimal] = {}
        self._caps: dict[tuple[str, str], Decimal] = {}
        self._max_price: dict[tuple[str, str], Decimal] = {}
        import asyncio
        self._lock = asyncio.Lock()

    # ----------------------------------------------------------- ledger
    def deposit(self, agent_id: str, amount, currency: str = "USD") -> Decimal:
        amt = to_decimal(amount)
        if amt <= 0:
            raise ValueError("deposit must be positive")
        key = (agent_id, currency.upper())
        self._balances[key] = self._balances.get(key, Decimal("0")) + amt
        return self._balances[key]

    def get_balance(self, agent_id: str, currency: str = "USD") -> Decimal:
        return self._balances.get((agent_id, currency.upper()), Decimal("0"))

    def get_balances(self, agent_id: str) -> dict:
        return {c: b for (a, c), b in self._balances.items() if a == agent_id}

    def set_spend_cap(self, payer: str, amount, currency: str = "USD"):
        """Payer-controlled monthly cap for one currency. amount == 0 removes the cap."""
        amt = to_decimal(amount, "cap")
        if amt < 0:
            raise ValueError("cap must be >= 0")
        key = (payer, currency.upper())
        if amt == 0:
            self._caps.pop(key, None)
        else:
            self._caps[key] = amt

    def set_max_exchange_price(self, payer: str, amount, currency: str = "USD"):
        """Payer-controlled maximum price of ONE exchange in one currency. amount == 0 removes it."""
        amt = to_decimal(amount, "max_exchange_price")
        if amt < 0:
            raise ValueError("max exchange price must be >= 0")
        key = (payer, currency.upper())
        if amt == 0:
            self._max_price.pop(key, None)
        else:
            self._max_price[key] = amt

    def _month_spend(self, payer: str, currency: str, now: datetime) -> Decimal:
        total = Decimal("0")
        for p in self._payments.values():
            if p.payer != payer or p.currency != currency or p.status not in ("pending", "completed", "reversal_failed"):
                continue
            try:
                ts = datetime.fromisoformat(p.timestamp)
            except ValueError:
                continue
            if ts.year == now.year and ts.month == now.month:
                total += p.amount
        return total

    # ---------------------------------------------------------- payments
    def _reject(self, payer, payee, message_id, amount, currency, reason, terms=None) -> PaymentRecord:
        rec = PaymentRecord(payer=str(payer), payee=str(payee), message_id=str(message_id),
                            amount=amount, currency=currency, status="rejected", reason=reason,
                            settlement_protocol=getattr(terms, "settlement_protocol", ""),
                            timestamp=self._clock().isoformat())
        self._payments[rec.payment_id] = rec
        return rec

    async def process_exchange_payment(self, payer: str, payee: str,
                                        message_id: str, terms: PaymentTerms) -> PaymentRecord:
        async with self._lock:
            return await self._process(payer, payee, message_id, terms)

    async def _process(self, payer, payee, message_id, terms) -> PaymentRecord:
        zero = Decimal("0")
        currency = terms.currency.upper() if isinstance(getattr(terms, "currency", None), str) and terms.currency else None
        rej = lambda reason, amt=zero: self._reject(payer, payee, message_id, amt, currency or "", reason, terms)

        if not isinstance(message_id, str) or not message_id:
            return rej("invalid_message_id")
        if not isinstance(payer, str) or not payer or not isinstance(payee, str) or not payee:
            return rej("invalid_party")

        # Idempotency: replay returns the original record, never charges again.
        existing_id = self._by_message.get(message_id)
        if existing_id:
            orig = self._payments[existing_id]
            if orig.payer == payer and orig.payee == payee:
                return orig
            return rej("idempotency_conflict")

        if payer == payee:
            return rej("payer_equals_payee")
        if currency is None:
            return rej("invalid_currency")
        model = terms.pricing_model
        if model not in KNOWN_PRICING_MODELS:
            return rej("unknown_pricing_model" if model not in UNSUPPORTED_PRICING_MODELS
                       else "unsupported_pricing_model")
        try:
            amount = zero if model == "free" else to_decimal(terms.price_per_exchange, "price_per_exchange")
        except ValueError as e:
            return rej(f"invalid_amount: {e}")
        if amount < 0:
            return rej("negative_amount")

        now = self._clock()
        # Free tier / zero price: nothing to settle; record it for history.
        if amount == 0:
            rec = PaymentRecord(payer=payer, payee=payee, amount=zero, currency=currency,
                                message_id=message_id, settlement_protocol=terms.settlement_protocol,
                                status="completed", timestamp=now.isoformat(),
                                reason="free" if model == "free" else "zero_price")
            self._payments[rec.payment_id] = rec
            self._by_message[message_id] = rec.payment_id
            return rec

        max_price = self._max_price.get((payer, currency))
        cap = self._caps.get((payer, currency))
        if max_price is None and cap is None:
            return rej("no_spend_limit_configured", amount)
        if max_price is not None and amount > max_price:
            return rej("exceeds_max_exchange_price", amount)
        if self.get_balance(payer, currency) < amount:
            return rej("insufficient_funds", amount)
        if cap is not None and self._month_spend(payer, currency, now) + amount > cap:
            return rej("monthly_cap_exceeded", amount)

        rec = PaymentRecord(payer=payer, payee=payee, amount=amount, currency=currency,
                            message_id=message_id, settlement_protocol=terms.settlement_protocol,
                            status="pending", timestamp=now.isoformat())
        # Atomic transfer (no awaits between the two postings).
        self._transfer(payer, payee, amount, currency)
        self._payments[rec.payment_id] = rec
        self._by_message[message_id] = rec.payment_id

        try:
            outcome = await self.settlement_provider.submit(rec)
        except Exception:
            outcome = "failed"
        self._apply_settlement(rec, outcome)
        return rec

    def _transfer(self, payer, payee, amount, currency):
        pk, ek = (payer, currency), (payee, currency)
        new_payer = self._balances.get(pk, Decimal("0")) - amount
        if new_payer < 0:
            raise ValueError("insufficient funds")
        self._balances[pk] = new_payer
        self._balances[ek] = self._balances.get(ek, Decimal("0")) + amount

    def _apply_settlement(self, rec: PaymentRecord, outcome: str):
        if rec.status != "pending":
            return
        if outcome == "completed":
            rec.status = "completed"
        elif outcome == "failed":
            self._reverse(rec)
        # anything else stays pending

    def _reverse(self, rec: PaymentRecord):
        """Reverse the ledger transfer without ever driving the payee negative.

        If the payee already spent the funds the transfer is left in place (the
        ledger stays consistent, no negative balance) and the payment is marked
        ``reversal_failed`` (a dispute the operator must resolve; see
        ``retry_reversal``)."""
        pk, ek = (rec.payer, rec.currency), (rec.payee, rec.currency)
        payee_bal = self._balances.get(ek, Decimal("0"))
        if payee_bal < rec.amount:
            rec.status = "reversal_failed"
            rec.reason = "settlement_failed_payee_funds_spent"
            return
        self._balances[ek] = payee_bal - rec.amount
        self._balances[pk] = self._balances.get(pk, Decimal("0")) + rec.amount
        rec.status = "failed"
        rec.reason = "settlement_failed"

    async def retry_reversal(self, payment_id: str) -> PaymentRecord:
        """Retry the reversal of a ``reversal_failed`` payment (e.g. after the payee is re-funded)."""
        async with self._lock:
            rec = self._payments[payment_id]
            if rec.status == "reversal_failed":
                self._reverse(rec)
            return rec

    async def refresh_settlement(self, payment_id: str) -> PaymentRecord:
        """Ask the provider for the current settlement state and apply it."""
        async with self._lock:
            rec = self._payments[payment_id]
            if rec.status == "pending":
                try:
                    outcome = await self.settlement_provider.status(payment_id)
                except Exception:
                    outcome = "pending"
                self._apply_settlement(rec, outcome)
            return rec

    def get_payment_history(self, agent_id: str) -> list[PaymentRecord]:
        return [p for p in self._payments.values() if p.payer == agent_id or p.payee == agent_id]
