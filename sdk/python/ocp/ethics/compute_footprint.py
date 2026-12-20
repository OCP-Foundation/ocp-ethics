"""
Compute Footprint Tracking and Aggregation.
Ref: Integration Spec INT-014,025, Ethics Bible §15

Tracks energy, FLOPs, and carbon for knowledge generation.
"""
from __future__ import annotations
import math
from dataclasses import dataclass
from datetime import datetime, timezone


def _check_nonneg(name: str, v):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
        raise ValueError(f"{name} must be a finite non-negative number")


@dataclass
class ComputeFootprint:
    flops_estimated: float = 0.0
    energy_kwh: float = 0.0
    carbon_gco2e: float = 0.0
    datacenter_region: str = ""

    def __post_init__(self):
        _check_nonneg("flops_estimated", self.flops_estimated)
        _check_nonneg("energy_kwh", self.energy_kwh)
        _check_nonneg("carbon_gco2e", self.carbon_gco2e)

    def to_dict(self) -> dict:
        d = {}
        if self.flops_estimated: d["flops_estimated"] = self.flops_estimated
        if self.energy_kwh: d["energy_kwh"] = self.energy_kwh
        if self.carbon_gco2e: d["carbon_gco2e"] = self.carbon_gco2e
        if self.datacenter_region: d["datacenter_region"] = self.datacenter_region
        return d


def _parse(value: str) -> datetime:
    dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class ComputeFootprintTracker:
    """Tracks and aggregates compute footprints across knowledge generation (bounded memory)."""
    MAX_ENTRIES = 100000

    def __init__(self):
        self._entries: list[tuple[str, ComputeFootprint, datetime]] = []

    def record(self, message_id: str, footprint: ComputeFootprint):
        self._entries.append((message_id, footprint, datetime.now(timezone.utc)))
        if len(self._entries) > self.MAX_ENTRIES:
            self._entries = self._entries[-self.MAX_ENTRIES // 2:]

    def aggregate(self, since: str = None) -> dict:
        """Aggregate footprints for reporting. `since` is an ISO-8601 timestamp (parsed, not string-compared)."""
        entries = self._entries
        if since:
            cutoff = _parse(since)  # ValueError on garbage rather than silently mis-filtering
            entries = [(m, f, t) for m, f, t in entries if t >= cutoff]

        total_flops = sum(f.flops_estimated for _, f, _ in entries)
        total_kwh = sum(f.energy_kwh for _, f, _ in entries)
        total_carbon = sum(f.carbon_gco2e for _, f, _ in entries)

        return {
            "total_messages": len(entries),
            "total_flops": total_flops,
            "total_energy_kwh": total_kwh,
            "total_carbon_gco2e": total_carbon,
            "period_start": entries[0][2].isoformat() if entries else None,
            "period_end": entries[-1][2].isoformat() if entries else None,
        }
