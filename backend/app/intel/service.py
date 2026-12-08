"""Cached, rate-limited intelligence lookups (design: "Source reputation", threat model rows on intel).

Per indicator and provider:
  1. A cached entry that has not expired is used (mode "cached", or "mock" for mock data).
  2. Otherwise the provider is asked. Success replaces the cache entry (mode "live" or "mock").
  3. If that fails and an expired entry exists, the expired entry is used and flagged stale.
  4. If nothing is available, the finding is "unavailable" with the reason. Nothing is filled in.

Privacy: internal addresses are never sent to a provider, and live lookups are made only
for publicly routable addresses. Mock findings count toward trust only for demo data.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.config import Settings
from app.intel.config import IntelConfig
from app.intel.providers import (MockProvider, NvdProvider, OtxProvider, ProviderOutcome, RateLimiter,
                                 VirusTotalProvider, reputation_from)
from app.intel.schemas import IntelFinding
from app.models import ThreatIntelligence
from app.models.enums import IntelMode
from app.schemas.monitoring import is_internal

_limiters: dict[str, RateLimiter] = {}


@dataclass
class ProviderSlot:
    """What answers for one provider in this run: a live client, a mock, or nothing (with the reason)."""
    name: str               # virustotal, otx, nvd
    provider: Any | None
    live: bool
    unavailable_reason: str | None = None


def make_http_client(settings: Settings, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    return httpx.Client(timeout=settings.intel_timeout_seconds, transport=transport, follow_redirects=False,
                        headers={"User-Agent": "tacd-threat-analysis/1"})


def _limiter(name: str, config: IntelConfig) -> RateLimiter:
    if name not in _limiters:
        _limiters[name] = RateLimiter(config.rate_limits[name])
    return _limiters[name]


def build_providers(settings: Settings, config: IntelConfig, client: httpx.Client) -> dict[str, ProviderSlot]:
    def secret(value: Any) -> str | None:
        return value.get_secret_value() if value is not None and value.get_secret_value() else None

    slots: dict[str, ProviderSlot] = {}
    for name, cls, key in (("virustotal", VirusTotalProvider, secret(settings.virustotal_api_key)),
                           ("otx", OtxProvider, secret(settings.otx_api_key))):
        if settings.intel_live_enabled and key:
            slots[name] = ProviderSlot(name, cls(client, _limiter(name, config), key), live=True)
        else:
            slots[name] = ProviderSlot(name, MockProvider(name, config), live=False)
    nvd_key = secret(settings.nvd_api_key)
    if settings.intel_live_enabled:
        limit_name = "nvd_with_key" if nvd_key else "nvd"
        slots["nvd"] = ProviderSlot("nvd", NvdProvider(client, _limiter(limit_name, config), nvd_key), live=True)
    else:
        slots["nvd"] = ProviderSlot("nvd", None, live=False, unavailable_reason="live lookups are turned off")
    return slots


def address_policy(value: str) -> tuple[bool, bool, str | None]:
    """(internal, may_query_live, reason when it may not be queried at all)."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False, False, "not an IP address"
    if is_internal(address):
        return True, False, "internal address: never sent to external providers"
    return False, address.is_global, None


def _finding(provider_name: str, indicator: str, data: dict[str, Any], mode: IntelMode,
             fetched_at: datetime, expires_at: datetime | None, stale: bool, data_mode: str | None,
             config: IntelConfig, now: datetime) -> IntelFinding:
    verdict, reputation, malware = reputation_from(provider_name, data, config)
    counts = reputation is not None and (mode is not IntelMode.MOCK or data_mode == "demo")
    return IntelFinding(provider=provider_name, indicator=indicator, status="ok", mode=mode, verdict=verdict,
                        reputation=reputation, malware_related=malware, fetched_at=fetched_at, expires_at=expires_at,
                        stale=stale, age_seconds=round((now - fetched_at).total_seconds(), 1),
                        counts_for_trust=counts, details=data)


def lookup(session: Session, config: IntelConfig, slot: ProviderSlot, indicator: str, indicator_type: str,
           data_mode: str | None, *, allow_live: bool = True, now: datetime | None = None) -> IntelFinding:
    now = now or datetime.now(timezone.utc)
    if slot.provider is None:
        return IntelFinding(provider=slot.name, indicator=indicator, status="unavailable",
                            reason=slot.unavailable_reason)
    if slot.live and not allow_live:
        return IntelFinding(provider=slot.name, indicator=indicator, status="not_queried",
                            reason="not a publicly routable address: no live lookup")
    provider_name = slot.provider.name
    cached = session.scalars(select(ThreatIntelligence).where(
        ThreatIntelligence.indicator == indicator, ThreatIntelligence.source == provider_name)).one_or_none()
    if cached is not None and cached.expires_at is not None and cached.expires_at > now:
        mode = IntelMode.MOCK if cached.mode is IntelMode.MOCK else IntelMode.CACHED
        return _finding(provider_name, indicator, cached.intelligence_data, mode, cached.fetched_at,
                        cached.expires_at, False, data_mode, config, now)

    outcome: ProviderOutcome = slot.provider.lookup(indicator)
    if outcome.ok:
        expires = now + timedelta(hours=config.cache_hours[slot.name])
        mode = IntelMode.LIVE if slot.live else IntelMode.MOCK
        _, reputation, _ = reputation_from(provider_name, outcome.data, config)
        session.execute(pg_insert(ThreatIntelligence).values(
            indicator=indicator, indicator_type=indicator_type, source=provider_name, mode=mode,
            reputation=Decimal(str(reputation)) if reputation is not None else None,
            intelligence_data=outcome.data, stale=False, fetched_at=now, expires_at=expires,
        ).on_conflict_do_update(index_elements=["indicator", "source"], set_={
            "mode": mode, "reputation": Decimal(str(reputation)) if reputation is not None else None,
            "intelligence_data": outcome.data, "stale": False, "fetched_at": now, "expires_at": expires}))
        return _finding(provider_name, indicator, outcome.data, mode, now, expires, False, data_mode,
                        config, now)
    if cached is not None:
        cached.stale = True
        mode = IntelMode.MOCK if cached.mode is IntelMode.MOCK else IntelMode.CACHED
        finding = _finding(provider_name, indicator, cached.intelligence_data, mode, cached.fetched_at,
                           cached.expires_at, True, data_mode, config, now)
        finding.reason = f"refetch failed ({outcome.error}); expired cached result used"
        return finding
    return IntelFinding(provider=provider_name, indicator=indicator, status="unavailable", reason=outcome.error)
