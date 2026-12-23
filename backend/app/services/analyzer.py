"""Async orchestration engine combining ML inference, heuristics, scoring, and caching."""

from __future__ import annotations

import asyncio
import datetime as dt
import time
import uuid

from app.cache import CacheService
from app.config import settings
from app.db import DatabaseService
from app.schemas import (
    DnsHeuristicResult,
    MlResult,
    RedirectResult,
    ScanReport,
    SslResult,
    Verdict,
    WhoisResult,
)
from app.services.ml_model import MlClassifierService
from app.services.security_checks import (
    check_dns_and_heuristics,
    check_ssl,
    check_whois,
    trace_redirects,
)
from app.services.url_utils import NormalizedUrlInfo, validate_and_normalize_url


def compute_weighted_score(
    ml: MlResult,
    whois: WhoisResult,
    ssl: SslResult,
    redirects: RedirectResult,
    dns_h: DnsHeuristicResult,
) -> tuple[int, Verdict, list[str]]:
    """Combine ML probability and cybersecurity signals into a transparent 0-100 Safety Score.

    100 = completely safe; 0 = highly malicious.
    """
    penalty = 0.0
    reasons: list[str] = []

    # 1. AI/ML Phishing Classifier (up to 48 penalty points)
    ml_prob = ml.phishing_probability
    ml_penalty = ml_prob * 48.0
    penalty += ml_penalty
    if ml_prob >= 0.70:
        reasons.append(f"AI/ML classifier detected strong phishing patterns ({ml_prob * 100:.0f}% risk).")
    elif ml_prob >= 0.40:
        reasons.append(f"AI/ML classifier noted moderately suspicious URL structure ({ml_prob * 100:.0f}% risk).")

    # 2. WHOIS / Domain Age (up to 18 penalty points)
    if whois.risk_level == "HIGH" and whois.status == "ok":
        penalty += 18.0
        reasons.append(f"Domain is very newly registered ({whois.domain_age_days} days old).")
    elif whois.risk_level == "MEDIUM":
        penalty += 8.0
        reasons.append(f"Domain was registered recently ({whois.domain_age_days} days old).")

    # 3. SSL/TLS Certificate (up to 18 penalty points)
    if ssl.status == "missing":
        penalty += 15.0
        reasons.append("Site uses unencrypted HTTP (missing HTTPS/TLS certificate).")
    elif ssl.is_expired:
        penalty += 18.0
        reasons.append("SSL/TLS certificate has expired.")
    elif ssl.is_self_signed:
        penalty += 18.0
        reasons.append("SSL/TLS certificate is self-signed and not trusted by a public CA.")
    elif not ssl.hostname_match and ssl.uses_https and ssl.status == "invalid":
        penalty += 16.0
        reasons.append("SSL/TLS certificate hostname does not match the target domain.")
    elif ssl.status == "invalid":
        penalty += 14.0
        reasons.append(ssl.message or "SSL/TLS certificate failed validation.")

    # 4. Redirect Chain (up to 14 penalty points)
    if redirects.suspicious_domain_crossed:
        penalty += 14.0
        reasons.append("Redirect chain passes through a suspicious or high-risk domain.")
    elif redirects.hop_count >= 4:
        penalty += 10.0
        reasons.append(f"URL performs an unusually long redirect chain ({redirects.hop_count} hops).")
    elif redirects.status == "blocked":
        penalty += 12.0
        reasons.append("Redirect chain attempted to contact a restricted internal host.")

    # 5. DNS & Heuristic Signals (up to 25 penalty points)
    if dns_h.is_raw_ip:
        penalty += 20.0
        reasons.append("URL uses a raw IP address instead of a registered domain name.")
    if dns_h.typosquat_score >= 0.78 and dns_h.closest_brand:
        penalty += 22.0
        reasons.append(
            f"Hostname strongly resembles '{dns_h.closest_brand}' (typosquatting score {dns_h.typosquat_score:.2f})."
        )
    if dns_h.has_suspicious_tld:
        penalty += 12.0
        reasons.append(f"Domain uses a high-risk TLD (.{dns_h.tld}) commonly abused for phishing.")
    if dns_h.is_url_shortener:
        penalty += 10.0
        reasons.append("URL uses a link shortener that conceals the real destination.")
    if len(dns_h.suspicious_keywords) >= 2:
        penalty += min(10.0, len(dns_h.suspicious_keywords) * 3.0)
        kw_sample = ", ".join(dns_h.suspicious_keywords[:4])
        reasons.append(f"Contains multiple credential-related keywords ({kw_sample}).")
    if not dns_h.is_raw_ip and dns_h.status == "partial" and not dns_h.has_a_record:
        penalty += 8.0
        reasons.append("Domain has no resolving DNS A/MX records.")

    safety_score = int(max(0, min(100, round(100.0 - penalty))))

    if safety_score >= 75:
        verdict: Verdict = "SAFE"
    elif safety_score >= 45:
        verdict = "SUSPICIOUS"
    else:
        verdict = "MALICIOUS"

    if not reasons:
        reasons.append("No phishing indicators, typosquatting, or certificate anomalies were detected.")

    return safety_score, verdict, reasons


class UrlAnalyzerService:
    """Coordinates caching, concurrent checks, ML scoring, and SQLite persistence."""

    def __init__(
        self,
        cache: CacheService,
        db: DatabaseService,
        ml: MlClassifierService,
    ) -> None:
        self._cache = cache
        self._db = db
        self._ml = ml

    async def analyze(self, raw_url: str) -> ScanReport:
        start = time.perf_counter()
        info: NormalizedUrlInfo = validate_and_normalize_url(raw_url)
        cache_key = f"phishguard:scan:{info.url_hash}"

        # 1. Cache lookup by SHA-256 hash of normalized URL
        cached = await self._cache.get_json(cache_key)
        if cached is not None:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            report = ScanReport.model_validate(cached)
            report = report.model_copy(
                update={
                    "scan_id": str(uuid.uuid4()),
                    "url": info.original_url,
                    "cache_hit": True,
                    "cache_backend": self._cache.backend,
                    "scan_time_ms": elapsed_ms,
                    "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                }
            )
            await self._db.save_scan(report)
            return report

        # 2. Run all 5 checks concurrently — one failing check never crashes the scan
        timeout = settings.check_timeout_seconds
        results = await asyncio.gather(
            check_whois(info, timeout=timeout),
            check_ssl(info, timeout=timeout),
            trace_redirects(info, timeout=timeout, max_hops=settings.max_redirects),
            check_dns_and_heuristics(info, timeout=timeout),
            asyncio.to_thread(self._ml.predict, info.normalized_url),
            return_exceptions=True,
        )

        whois_res = (
            results[0]
            if isinstance(results[0], WhoisResult)
            else WhoisResult(
                status="error",
                domain=info.registered_domain or info.hostname,
                risk_level="UNKNOWN",
                message="WHOIS check failed unexpectedly.",
            )
        )
        ssl_res = (
            results[1]
            if isinstance(results[1], SslResult)
            else SslResult(
                status="error",
                uses_https=info.scheme == "https",
                risk_level="UNKNOWN",
                message="SSL/TLS inspection failed unexpectedly.",
            )
        )
        redirect_res = (
            results[2]
            if isinstance(results[2], RedirectResult)
            else RedirectResult(
                status="error",
                hop_count=0,
                final_url=info.normalized_url,
                risk_level="UNKNOWN",
                message="Redirect trace failed unexpectedly.",
            )
        )
        dns_res = (
            results[3]
            if isinstance(results[3], DnsHeuristicResult)
            else DnsHeuristicResult(
                status="error",
                risk_level="UNKNOWN",
                message="DNS/heuristic check failed unexpectedly.",
            )
        )
        ml_res = (
            results[4]
            if isinstance(results[4], MlResult)
            else MlResult(
                status="error",
                model_type="Unavailable",
                phishing_probability=0.5,
                prediction="PHISHING",
                top_features=[],
                raw_features={},
            )
        )

        safety_score, verdict, reasons = compute_weighted_score(
            ml_res, whois_res, ssl_res, redirect_res, dns_res
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

        report = ScanReport(
            scan_id=str(uuid.uuid4()),
            url=info.original_url,
            normalized_url=info.normalized_url,
            url_hash=info.url_hash,
            hostname=info.hostname,
            registered_domain=info.registered_domain,
            safety_score=safety_score,
            verdict=verdict,
            cache_hit=False,
            cache_backend=self._cache.backend,
            scan_time_ms=elapsed_ms,
            scanned_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            reasons=reasons,
            whois=whois_res,
            ssl=ssl_res,
            redirects=redirect_res,
            dns_heuristics=dns_res,
            ml=ml_res,
        )

        await self._cache.set_json(cache_key, report.model_dump(), ttl=settings.cache_ttl_seconds)
        await self._db.save_scan(report)
        return report
