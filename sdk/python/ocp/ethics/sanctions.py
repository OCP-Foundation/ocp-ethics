"""
Sanctions Screening Gate — checks OFAC/EU/UN before bond formation.
Ref: OCP Ethics Bible v2.1 §29

Honesty rules:
  * ``lists_checked`` only names lists that were ACTUALLY consulted (the local
    blocklist, plus whatever lists the configured provider declares via its
    ``lists`` attribute).
  * ``unchecked_lists`` names the standard lists that were NOT consulted and
    ``complete`` is True only when every standard list was covered.
  * ``cleared`` means "no match in the lists checked and no provider error".
    By default (``require_full_coverage=True``) ``cleared`` is False unless all standard
    lists were covered, so a screener with no provider can never report a clean result.
    Pass ``require_full_coverage=False`` only to accept partial coverage knowingly.
  * Matching is EXACT on the normalised name (Unicode-folded, common look-alike letters folded,
    corporate suffixes dropped). It is not fuzzy: a different trading name or spelling does not match.
"""
from __future__ import annotations
import re
import time
import unicodedata
from dataclasses import dataclass, field


_CORP_SUFFIXES = frozenset({
    "inc", "incorporated", "llc", "ltd", "limited", "corp", "corporation", "co", "company",
    "gmbh", "ag", "sa", "sas", "sarl", "srl", "spa", "plc", "lp", "llp", "bv", "nv", "ab", "as",
    "oy", "oao", "ooo", "zao", "pjsc", "jsc", "ojsc", "pte", "pty", "kk", "sdn", "bhd", "ulc",
})
_PUNCT = re.compile(r"[^\w\s]|_", re.UNICODE)

# Common Cyrillic / Greek letters that render like Latin ones. NFKC/NFKD do not fold them, so without this a
# sanctioned name written with one look-alike letter would not match the blocklist. Not a full Unicode
# confusables table: matching remains EXACT on the normalised name (no fuzzy or transliteration matching).
_CONFUSABLES = str.maketrans({
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ӏ": "l", "ԁ": "d",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "η": "n",
})


def normalize_name(name: str) -> str:
    """Canonical form for sanctions matching and cache keys.

    NFKC, strip invisible/format characters, drop diacritics, casefold, replace
    punctuation by spaces, collapse whitespace, strip leading 'the' and trailing
    corporate suffixes (Inc, LLC, Ltd, GmbH, ...).
    """
    if not isinstance(name, str):
        raise TypeError("organization name must be a string")
    s = unicodedata.normalize("NFKC", name)
    s = "".join(ch for ch in s if unicodedata.category(ch) not in ("Cf", "Cc") or ch.isspace())
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = s.casefold().translate(_CONFUSABLES)
    s = _PUNCT.sub(" ", s)
    tokens = s.split()
    if tokens and tokens[0] == "the" and len(tokens) > 1:
        tokens = tokens[1:]
    while len(tokens) > 1 and tokens[-1] in _CORP_SUFFIXES:
        tokens.pop()
    return " ".join(tokens)


@dataclass
class SanctionsResult:
    """Result of a sanctions screening."""
    cleared: bool
    lists_checked: list[str] = field(default_factory=list)
    matches: list[str] = field(default_factory=list)
    checked_at: float = 0.0
    valid_until: float = 0.0
    unchecked_lists: list[str] = field(default_factory=list)
    complete: bool = False
    errors: list[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.checked_at:
            self.checked_at = time.time()
        if not self.valid_until:
            self.valid_until = self.checked_at + 48 * 3600  # 48h cache

    def is_valid(self) -> bool:
        return time.time() < self.valid_until


class SanctionsScreener:
    """
    Screens deploying organizations against sanctions lists.

    Usage:
        screener = SanctionsScreener()
        result = await screener.screen("ExampleCorp", jurisdiction="US")
    """

    LISTS = ["OFAC_SDN", "EU_CONSOLIDATED", "UN_SECURITY_COUNCIL"]
    MAX_CACHE = 10000

    def __init__(self, list_provider=None, require_full_coverage: bool = True):
        self.list_provider = list_provider
        self.require_full_coverage = require_full_coverage
        self._cache: dict[str, SanctionsResult] = {}
        self._sanctioned: set[str] = set()  # local blocklist (normalized)

    @staticmethod
    def _cache_key(norm: str, jurisdiction: str | None) -> str:
        return f"{norm}\x00{(jurisdiction or 'ALL').strip().upper()}"

    async def screen(self, organization: str,
                     jurisdiction: str | None = None) -> SanctionsResult:
        """Screen an organization against sanctions lists."""
        norm = normalize_name(organization)
        if not norm:
            raise ValueError("organization name is empty after normalisation")
        cache_key = self._cache_key(norm, jurisdiction)
        cached = self._cache.get(cache_key)
        if cached is not None and cached.is_valid():
            return cached

        matches: list[str] = []
        checked = ["LOCAL_BLOCKLIST"]
        errors: list[str] = []
        if norm in self._sanctioned:
            matches.append("LOCAL_BLOCKLIST")

        if self.list_provider:
            try:
                external = await self.list_provider.check(organization, jurisdiction)
                matches.extend(external or [])
                declared = list(getattr(self.list_provider, "lists", None) or [])
                checked.extend(declared or ["EXTERNAL_PROVIDER"])
            except Exception as e:  # fail closed on provider failure
                errors.append(f"provider error: {type(e).__name__}")

        unchecked = [l for l in self.LISTS if l not in checked]
        complete = not unchecked and not errors
        cleared = not matches and not errors and (complete or not self.require_full_coverage)
        result = SanctionsResult(
            cleared=cleared, lists_checked=checked, matches=matches,
            unchecked_lists=unchecked, complete=complete, errors=errors)
        if not errors:  # never cache a failed screening
            if len(self._cache) >= self.MAX_CACHE:
                self._cache.pop(next(iter(self._cache)))
            self._cache[cache_key] = result
        return result

    def add_to_blocklist(self, organization: str):
        norm = normalize_name(organization)
        if norm:
            self._sanctioned.add(norm)
        self._cache.clear()  # stale 'cleared' results must not survive a blocklist change

    def remove_from_blocklist(self, organization: str):
        self._sanctioned.discard(normalize_name(organization))
        self._cache.clear()

    def clear_cache(self):
        self._cache.clear()
