"""Threat-intelligence providers: VirusTotal v3, AlienVault OTX and NVD 2.0, plus mocks.

Every call returns a ProviderOutcome; nothing raises into the agent. Failures are named:
  timeout, network_error, rate_limited_by_provider (HTTP 429), bad_api_key (401/403),
  provider_error (5xx after one retry), http_<code>, unexpected_response (body that does
  not match the documented shape), local_rate_limit (this process's own limit).
GET requests are safe to repeat, so a timeout, network error or 5xx is retried once
after a short pause; nothing else is retried. Responses are reduced to a small,
validated summary; the raw body is never stored or logged.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from app.intel.config import IntelConfig, RateLimit

RETRY_PAUSE_SECONDS = 0.5
MAX_TAGS = 20


@dataclass
class ProviderOutcome:
    ok: bool
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


class RateLimiter:
    """At most `requests` calls per `per_seconds` window, per provider, in this process."""

    def __init__(self, limit: RateLimit) -> None:
        self.limit = limit
        self.calls: deque[float] = deque()
        self.lock = threading.Lock()

    def allow(self) -> bool:
        now = time.monotonic()
        with self.lock:
            while self.calls and now - self.calls[0] > self.limit.per_seconds:
                self.calls.popleft()
            if len(self.calls) >= self.limit.requests:
                return False
            self.calls.append(now)
            return True


# --- Response shapes (only the fields used) ------------------------------------------------


class _Loose(BaseModel):
    model_config = ConfigDict(extra="ignore")


class _VtStats(_Loose):
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0


class _VtAttributes(_Loose):
    last_analysis_stats: _VtStats


class _VtData(_Loose):
    attributes: _VtAttributes


class _VtResponse(_Loose):
    data: _VtData


class _OtxFamily(_Loose):
    display_name: str = ""


class _OtxPulse(_Loose):
    tags: list[str] = []
    malware_families: list[_OtxFamily] = []


class _OtxPulseInfo(_Loose):
    count: int
    pulses: list[_OtxPulse] = []


class _OtxResponse(_Loose):
    pulse_info: _OtxPulseInfo


class _NvdDescription(_Loose):
    lang: str
    value: str


class _NvdCvssData(_Loose):
    baseScore: float
    baseSeverity: str | None = None


class _NvdCvssMetric(_Loose):
    cvssData: _NvdCvssData


class _NvdMetrics(_Loose):
    cvssMetricV31: list[_NvdCvssMetric] = []
    cvssMetricV40: list[_NvdCvssMetric] = []


class _NvdCve(_Loose):
    id: str
    published: str | None = None
    descriptions: list[_NvdDescription] = []
    metrics: _NvdMetrics = _NvdMetrics()


class _NvdVulnerability(_Loose):
    cve: _NvdCve


class _NvdResponse(_Loose):
    totalResults: int
    vulnerabilities: list[_NvdVulnerability] = []


# --- HTTP ----------------------------------------------------------------------------------


class HttpProvider:
    name = "http"

    def __init__(self, client: httpx.Client, limiter: RateLimiter, api_key: str | None) -> None:
        self.client = client
        self.limiter = limiter
        self.api_key = api_key

    def _get(self, url: str, headers: dict[str, str], params: dict[str, str] | None = None) -> tuple[Any, str | None]:
        if not self.limiter.allow():
            return None, "local_rate_limit"
        for attempt in (1, 2):
            try:
                response = self.client.get(url, headers=headers, params=params)
            except httpx.TimeoutException:
                error = "timeout"
            except httpx.TransportError:
                error = "network_error"
            else:
                if response.status_code == 200:
                    try:
                        return response.json(), None
                    except ValueError:
                        return None, "unexpected_response"
                if response.status_code == 404:
                    return {}, None  # the provider has no record of this indicator
                if response.status_code in (401, 403):
                    return None, "bad_api_key"
                if response.status_code == 429:
                    return None, "rate_limited_by_provider"
                if response.status_code < 500:
                    return None, f"http_{response.status_code}"
                error = "provider_error"
            if attempt == 1:
                time.sleep(RETRY_PAUSE_SECONDS)
        return None, error


class VirusTotalProvider(HttpProvider):
    name = "virustotal"
    url = "https://www.virustotal.com/api/v3/ip_addresses/{}"

    def lookup(self, indicator: str) -> ProviderOutcome:
        body, error = self._get(self.url.format(indicator), {"x-apikey": self.api_key or ""})
        if error:
            return ProviderOutcome(False, error=error)
        if body == {}:
            return ProviderOutcome(True, {"found": False})
        try:
            stats = _VtResponse.model_validate(body).data.attributes.last_analysis_stats
        except ValidationError:
            return ProviderOutcome(False, error="unexpected_response")
        return ProviderOutcome(True, {"found": True, **stats.model_dump()})


class OtxProvider(HttpProvider):
    name = "otx"
    url = "https://otx.alienvault.com/api/v1/indicators/{}/{}/general"

    def lookup(self, indicator: str) -> ProviderOutcome:
        kind = "IPv6" if ":" in indicator else "IPv4"
        body, error = self._get(self.url.format(kind, indicator), {"X-OTX-API-KEY": self.api_key or ""})
        if error:
            return ProviderOutcome(False, error=error)
        if body == {}:
            return ProviderOutcome(True, {"found": False, "pulses": 0, "tags": []})
        try:
            info = _OtxResponse.model_validate(body).pulse_info
        except ValidationError:
            return ProviderOutcome(False, error="unexpected_response")
        tags = sorted({t.strip().lower()[:40] for p in info.pulses for t in p.tags if t.strip()})[:MAX_TAGS]
        families = sorted({f.display_name[:60] for p in info.pulses for f in p.malware_families if f.display_name})
        return ProviderOutcome(True, {"found": True, "pulses": info.count, "tags": tags,
                                      "malware_families": families[:MAX_TAGS]})


class NvdProvider(HttpProvider):
    name = "nvd"
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def lookup(self, indicator: str) -> ProviderOutcome:
        headers = {"apiKey": self.api_key} if self.api_key else {}
        body, error = self._get(self.url, headers, params={"cveId": indicator})
        if error:
            return ProviderOutcome(False, error=error)
        try:
            parsed = _NvdResponse.model_validate(body) if body else _NvdResponse(totalResults=0)
        except ValidationError:
            return ProviderOutcome(False, error="unexpected_response")
        if not parsed.vulnerabilities:
            return ProviderOutcome(True, {"found": False})
        cve = parsed.vulnerabilities[0].cve
        metric = (cve.metrics.cvssMetricV40 or cve.metrics.cvssMetricV31 or [None])[0]
        description = next((d.value for d in cve.descriptions if d.lang == "en"), "")
        return ProviderOutcome(True, {"found": True, "id": cve.id, "published": cve.published,
                                      "description": description[:1000],
                                      "cvss_score": metric.cvssData.baseScore if metric else None,
                                      "cvss_severity": metric.cvssData.baseSeverity if metric else None})


# --- Mocks ---------------------------------------------------------------------------------


class MockProvider:
    """Answers only for the indicators listed under `mock_indicators` in intel.yaml; labelled mock."""

    def __init__(self, name: str, config: IntelConfig) -> None:
        self.name = f"mock_{name}"
        self.real_name = name
        self.config = config

    def lookup(self, indicator: str) -> ProviderOutcome:
        entry = self.config.mock_indicators.get(indicator, {}).get(self.real_name)
        if entry is None:
            return ProviderOutcome(True, {"found": False, "pulses": 0, "tags": []})
        if self.real_name == "virustotal":
            return ProviderOutcome(True, {"found": True, **{k: int(entry.get(k, 0)) for k in
                                                            ("malicious", "suspicious", "harmless", "undetected")}})
        return ProviderOutcome(True, {"found": True, "pulses": int(entry.get("pulses", 0)),
                                      "tags": [str(t) for t in entry.get("tags", [])], "malware_families": []})


# --- Reputation mapping (provisional, documented in intel.yaml) ------------------------------


def reputation_from(provider: str, data: dict[str, Any], config: IntelConfig) -> tuple[str, float | None, bool]:
    """(verdict, reputation or None for no data, malware_related)."""
    if provider.endswith("virustotal"):
        if not data.get("found"):
            return "no_data", None, False
        engines = sum(int(data.get(k, 0)) for k in ("malicious", "suspicious", "harmless", "undetected"))
        if engines < config.reputation.virustotal.min_engines:
            return "no_data", None, False
        ratio = int(data.get("malicious", 0)) / engines
        band = next(b for b in config.reputation.virustotal.ratio_bands if ratio >= b.min_ratio)
        return band.verdict, band.reputation, False
    if provider.endswith("otx"):
        pulses = int(data.get("pulses", 0))
        tags = " ".join([*data.get("tags", []), *data.get("malware_families", [])]).lower()
        malware = bool(data.get("malware_families")) or any(t in tags for t in config.reputation.otx.malware_tags)
        band = next((b for b in config.reputation.otx.pulse_bands if pulses >= b.min_pulses), None)
        if band is None:
            return "no_data", None, False  # no reports is not evidence of "clean"
        return band.verdict, band.reputation, malware
    return "no_data", None, False
