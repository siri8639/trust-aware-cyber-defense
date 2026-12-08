"""Phase 3.4.1-2: intel settings, reputation mapping, provider clients (mocked HTTP) and the cache."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.intel import providers as providers_module
from app.intel import service as intel_service
from app.intel.config import INTEL_FILE, IntelConfigError, RateLimit, load_intel_config
from app.intel.providers import (MockProvider, NvdProvider, OtxProvider, RateLimiter, VirusTotalProvider,
                                 reputation_from)
from app.intel.service import ProviderSlot, address_policy, build_providers, lookup, make_http_client
from app.models import ThreatIntelligence
from app.models.enums import IntelMode

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def config():  # noqa: ANN201
    return load_intel_config()


@pytest.fixture(autouse=True)
def no_retry_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(providers_module, "RETRY_PAUSE_SECONDS", 0)
    # The rate limiters are process-wide by design; each test starts with fresh ones.
    monkeypatch.setattr(intel_service, "_limiters", {})


def client_for(handler: Callable[[httpx.Request], httpx.Response]) -> tuple[httpx.Client, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    return httpx.Client(transport=httpx.MockTransport(record), timeout=1), seen


def vt_body(malicious: int, harmless: int = 60, suspicious: int = 0, undetected: int = 10) -> dict[str, Any]:
    return {"data": {"id": "x", "attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected},
        "country": "ZZ"}}}


def unlimited() -> RateLimiter:
    return RateLimiter(RateLimit(requests=1000, per_seconds=1))


# --- Settings file and reputation mapping ---------------------------------------------------


def test_intel_file_loads_and_bad_files_are_refused(config, tmp_path: Path) -> None:  # noqa: ANN001
    assert config.version and len(config.file_sha256) == 64
    assert config.rate_limits["virustotal"].requests == 4
    text = INTEL_FILE.read_text(encoding="utf-8")
    for old, new, message in [("id: T1046,", "id: X1046,", "not an ATT&CK technique id"),
                              ("min_ratio: 0.20", "min_ratio: 0.01", "descending"),
                              ("  nvd: 168\n", "", "cache_hours")]:
        path = tmp_path / "intel.yaml"
        path.write_text(text.replace(old, new, 1), encoding="utf-8")
        with pytest.raises(IntelConfigError, match=message):
            load_intel_config(path)


@pytest.mark.parametrize(("malicious", "harmless", "expected"), [
    (20, 60, ("malicious", 0.95)), (9, 70, ("malicious", 0.85)), (5, 70, ("suspicious", 0.70)),
    (1, 80, ("suspicious", 0.55)), (0, 80, ("clean", 0.15))])
def test_virustotal_ratio_bands(config, malicious: int, harmless: int, expected: tuple) -> None:  # noqa: ANN001
    verdict, reputation, _ = reputation_from("virustotal", {"found": True, "malicious": malicious,
                                                            "harmless": harmless, "undetected": 10}, config)
    assert (verdict, reputation) == expected


def test_no_data_is_never_a_number(config) -> None:  # noqa: ANN001
    assert reputation_from("virustotal", {"found": False}, config)[1] is None
    assert reputation_from("virustotal", {"found": True, "malicious": 1, "harmless": 3}, config)[1] is None  # < 10 engines
    assert reputation_from("otx", {"found": True, "pulses": 0, "tags": []}, config) == ("no_data", None, False)
    assert reputation_from("otx", {"found": True, "pulses": 12, "tags": ["Botnet"]}, config) == ("malicious", 0.9, True)
    assert reputation_from("otx", {"pulses": 1, "tags": [], "malware_families": ["Emotet"]}, config)[2] is True


# --- Provider clients over mocked HTTP --------------------------------------------------------


def test_virustotal_success_sends_key_in_header_only() -> None:
    client, seen = client_for(lambda r: httpx.Response(200, json=vt_body(12)))
    outcome = VirusTotalProvider(client, unlimited(), "secret-key").lookup("203.0.113.7")
    assert outcome.ok and outcome.data == {"found": True, "malicious": 12, "suspicious": 0, "harmless": 60,
                                           "undetected": 10}
    assert seen[0].headers["x-apikey"] == "secret-key" and "secret-key" not in str(seen[0].url)
    assert str(seen[0].url) == "https://www.virustotal.com/api/v3/ip_addresses/203.0.113.7"


@pytest.mark.parametrize(("status", "error"), [(401, "bad_api_key"), (403, "bad_api_key"),
                                               (429, "rate_limited_by_provider"), (400, "http_400")])
def test_http_errors_are_named_and_not_retried(status: int, error: str) -> None:
    client, seen = client_for(lambda r: httpx.Response(status, json={"error": {"message": "nope"}}))
    outcome = VirusTotalProvider(client, unlimited(), "k").lookup("203.0.113.7")
    assert (outcome.ok, outcome.error, len(seen)) == (False, error, 1)


def test_timeouts_network_errors_and_5xx_are_retried_once() -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    client, seen = client_for(timeout)
    assert VirusTotalProvider(client, unlimited(), "k").lookup("203.0.113.7").error == "timeout" and len(seen) == 2

    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client, seen = client_for(refused)
    assert OtxProvider(client, unlimited(), "k").lookup("203.0.113.7").error == "network_error" and len(seen) == 2

    replies = iter([httpx.Response(503), httpx.Response(200, json=vt_body(3))])
    client, seen = client_for(lambda r: next(replies))
    outcome = VirusTotalProvider(client, unlimited(), "k").lookup("203.0.113.7")
    assert outcome.ok and outcome.data["malicious"] == 3 and len(seen) == 2


@pytest.mark.parametrize("response", [httpx.Response(200, content=b"<html>not json"),
                                      httpx.Response(200, json={"data": {"attributes": {}}}),
                                      httpx.Response(200, json=[1, 2])])
def test_unexpected_bodies_are_refused(response: httpx.Response) -> None:
    client, _ = client_for(lambda r: response)
    assert VirusTotalProvider(client, unlimited(), "k").lookup("203.0.113.7").error == "unexpected_response"


def test_not_found_means_no_record() -> None:
    client, _ = client_for(lambda r: httpx.Response(404, json={"error": {"code": "NotFoundError"}}))
    assert VirusTotalProvider(client, unlimited(), "k").lookup("203.0.113.7").data == {"found": False}


def test_otx_parsing_and_ipv6_path() -> None:
    body = {"pulse_info": {"count": 5, "pulses": [
        {"tags": ["Scanner", "SSH "], "malware_families": [{"display_name": "Mirai"}]},
        {"tags": ["scanner"], "malware_families": []}]}, "other": "ignored"}
    client, seen = client_for(lambda r: httpx.Response(200, json=body))
    outcome = OtxProvider(client, unlimited(), "k").lookup("2001:db8::7")
    assert outcome.data == {"found": True, "pulses": 5, "tags": ["scanner", "ssh"], "malware_families": ["Mirai"]}
    assert "/indicators/IPv6/2001:db8::7/general" in str(seen[0].url)
    assert seen[0].headers["X-OTX-API-KEY"] == "k"


def test_nvd_parsing_with_and_without_key() -> None:
    body = {"totalResults": 1, "vulnerabilities": [{"cve": {
        "id": "CVE-2021-44228", "published": "2021-12-10T10:15:09.143",
        "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Log4Shell remote code execution"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]}}}]}
    client, seen = client_for(lambda r: httpx.Response(200, json=body))
    outcome = NvdProvider(client, unlimited(), None).lookup("CVE-2021-44228")
    assert outcome.data["cvss_score"] == 10.0 and outcome.data["description"].startswith("Log4Shell")
    assert seen[0].url.params["cveId"] == "CVE-2021-44228" and "apiKey" not in seen[0].headers
    NvdProvider(client, unlimited(), "nvd-key").lookup("CVE-2021-44228")
    assert seen[1].headers["apiKey"] == "nvd-key"
    client, _ = client_for(lambda r: httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []}))
    assert NvdProvider(client, unlimited(), None).lookup("CVE-1999-0001").data == {"found": False}


def test_local_rate_limit_stops_requests_before_they_are_sent() -> None:
    client, seen = client_for(lambda r: httpx.Response(200, json=vt_body(1)))
    provider = VirusTotalProvider(client, RateLimiter(RateLimit(requests=2, per_seconds=60)), "k")
    results = [provider.lookup("203.0.113.7").error for _ in range(3)]
    assert results == [None, None, "local_rate_limit"] and len(seen) == 2


def test_mock_provider_answers_only_for_listed_indicators(config) -> None:  # noqa: ANN001
    mock = MockProvider("virustotal", config)
    assert mock.name == "mock_virustotal" and mock.lookup("203.0.113.7").data["malicious"] == 12
    assert mock.lookup("8.8.8.8").data == {"found": False, "pulses": 0, "tags": []}


# --- Address policy and provider selection --------------------------------------------------


@pytest.mark.parametrize(("value", "expected"), [
    ("10.0.0.5", (True, False)), ("192.168.1.1", (True, False)), ("fd00::1", (True, False)),
    ("8.8.8.8", (False, True)), ("203.0.113.7", (False, False)), ("2001:db8::1", (False, False))])
def test_address_policy(value: str, expected: tuple[bool, bool]) -> None:
    internal, live, reason = address_policy(value)
    assert (internal, live) == expected
    assert (reason is not None) == internal


def test_provider_selection(make_settings: Callable[..., Settings], config) -> None:  # noqa: ANN001
    client = make_http_client(make_settings())
    slots = build_providers(make_settings(), config, client)
    assert (slots["virustotal"].live, slots["otx"].live, slots["nvd"].live) == (False, False, True)  # no keys: mocks
    keyed = build_providers(make_settings(virustotal_api_key="vt", otx_api_key="otx"), config, client)
    assert keyed["virustotal"].live and keyed["otx"].live
    offline = build_providers(make_settings(virustotal_api_key="vt", intel_live_enabled=False), config, client)
    assert not offline["virustotal"].live and offline["nvd"].provider is None


# --- Cache, staleness and trust eligibility (real database) ---------------------------------


def slot_with(handler: Callable[[httpx.Request], httpx.Response]) -> tuple[ProviderSlot, list[httpx.Request]]:
    client, seen = client_for(handler)
    return ProviderSlot("virustotal", VirusTotalProvider(client, unlimited(), "k"), live=True), seen


def test_live_then_cached_then_stale(db_session: Session, config) -> None:  # noqa: ANN001
    slot, seen = slot_with(lambda r: httpx.Response(200, json=vt_body(12)))
    first = lookup(db_session, config, slot, "198.51.100.200", "ip", "uploaded", now=NOW)
    assert (first.status, first.mode, first.verdict, first.reputation, first.counts_for_trust) == (
        "ok", IntelMode.LIVE, "malicious", 0.85, True)
    row = db_session.scalars(select(ThreatIntelligence).where(ThreatIntelligence.indicator == "198.51.100.200")).one()
    assert row.mode is IntelMode.LIVE and row.expires_at == NOW + timedelta(hours=24)

    second = lookup(db_session, config, slot, "198.51.100.200", "ip", "uploaded", now=NOW + timedelta(hours=2))
    assert second.mode is IntelMode.CACHED and second.age_seconds == 7200 and len(seen) == 1  # no second request

    failing, _ = slot_with(lambda r: httpx.Response(429))
    later = NOW + timedelta(hours=30)
    stale = lookup(db_session, config, failing, "198.51.100.200", "ip", "uploaded", now=later)
    assert (stale.status, stale.mode, stale.stale, stale.reputation) == ("ok", IntelMode.CACHED, True, 0.85)
    assert "rate_limited_by_provider" in (stale.reason or "") and stale.age_seconds == 30 * 3600
    db_session.flush()
    assert db_session.scalars(select(ThreatIntelligence.stale).where(
        ThreatIntelligence.indicator == "198.51.100.200")).one() is True

    nothing = lookup(db_session, config, failing, "198.51.100.201", "ip", "uploaded", now=later)
    assert (nothing.status, nothing.reason, nothing.reputation) == ("unavailable", "rate_limited_by_provider", None)


def test_mock_counts_for_trust_only_on_demo_data(db_session: Session, config) -> None:  # noqa: ANN001
    slot = ProviderSlot("virustotal", MockProvider("virustotal", config), live=False)
    real = lookup(db_session, config, slot, "203.0.113.7", "ip", "uploaded", now=NOW)
    demo = lookup(db_session, config, slot, "203.0.113.7", "ip", "demo", now=NOW)
    assert real.mode is IntelMode.MOCK and real.reputation == 0.85 and real.counts_for_trust is False
    assert demo.mode is IntelMode.MOCK and demo.counts_for_trust is True
    stored = db_session.scalars(select(ThreatIntelligence).where(ThreatIntelligence.indicator == "203.0.113.7")).one()
    assert stored.source == "mock_virustotal"  # mock rows never pose as real provider data


def test_live_slot_skips_non_public_addresses(db_session: Session, config) -> None:  # noqa: ANN001
    slot, seen = slot_with(lambda r: httpx.Response(200, json=vt_body(1)))
    result = lookup(db_session, config, slot, "203.0.113.9", "ip", "uploaded", allow_live=False, now=NOW)
    assert result.status == "not_queried" and not seen
    unavailable = ProviderSlot("nvd", None, live=False, unavailable_reason="live lookups are turned off")
    assert lookup(db_session, config, unavailable, "CVE-2021-44228", "cve", None).status == "unavailable"


def test_bodies_are_reduced_to_a_summary() -> None:
    body = vt_body(2)
    body["data"]["attributes"]["whois"] = "x" * 10_000
    client, _ = client_for(lambda r: httpx.Response(200, json=body))
    data = VirusTotalProvider(client, unlimited(), "k").lookup("203.0.113.7").data
    assert len(json.dumps(data)) < 200
