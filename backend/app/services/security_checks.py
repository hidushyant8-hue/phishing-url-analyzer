"""Cybersecurity Heuristics Engine: WHOIS, SSL/TLS, Redirect Tracer, and DNS signals."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import socket
import ssl
from typing import Any
from urllib.parse import urljoin, urlparse

import dns.resolver
import httpx

from app.schemas import (
    DnsHeuristicResult,
    RedirectHop,
    RedirectResult,
    RiskLevel,
    SslResult,
    WhoisResult,
)
from app.services.url_utils import NormalizedUrlInfo, is_ip_literal, is_safe_outbound_host
from ml.features import (
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    compute_typosquatting,
    find_suspicious_keywords,
    get_registered_domain,
    get_tld,
)

logger = logging.getLogger(__name__)

USER_AGENT = "PhishGuard-Scanner/1.0 (+https://github.com/hidushyant8-hue/phishing-url-analyzer)"


def _coerce_datetime(value: Any) -> dt.datetime | None:
    if value is None:
        return None
    if isinstance(value, list):
        candidates = [_coerce_datetime(v) for v in value]
        valid = [c for c in candidates if c is not None]
        return min(valid) if valid else None
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=dt.timezone.utc)
        return value.astimezone(dt.timezone.utc)
    if isinstance(value, dt.date):
        return dt.datetime(value.year, value.month, value.day, tzinfo=dt.timezone.utc)
    if isinstance(value, str):
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
            try:
                parsed = dt.datetime.strptime(value[:19], fmt)
                return parsed.replace(tzinfo=dt.timezone.utc)
            except ValueError:
                continue
    return None


def _run_whois_sync(domain: str) -> dict[str, Any]:
    import whois

    record = whois.whois(domain)
    return {
        "creation_date": _coerce_datetime(getattr(record, "creation_date", None)),
        "expiration_date": _coerce_datetime(getattr(record, "expiration_date", None)),
        "registrar": getattr(record, "registrar", None),
    }


async def check_whois(info: NormalizedUrlInfo, timeout: float = 4.0) -> WhoisResult:
    """Fetch WHOIS creation date and flag domains younger than 30 / 180 days."""
    if is_ip_literal(info.hostname):
        return WhoisResult(
            status="skipped",
            domain=info.hostname,
            risk_level="HIGH",
            message="WHOIS skipped because host is a raw IP address instead of a domain.",
        )

    domain = info.registered_domain or info.hostname
    try:
        data = await asyncio.wait_for(asyncio.to_thread(_run_whois_sync, domain), timeout=timeout)
    except asyncio.TimeoutError:
        return WhoisResult(
            status="unavailable",
            domain=domain,
            risk_level="UNKNOWN",
            message=f"WHOIS lookup timed out after {timeout:.1f}s.",
        )
    except Exception as exc:
        logger.debug("WHOIS failed for %s: %s", domain, exc)
        return WhoisResult(
            status="unavailable",
            domain=domain,
            risk_level="UNKNOWN",
            message="WHOIS record unavailable or rate-limited by registrar.",
        )

    creation_dt: dt.datetime | None = data.get("creation_date")
    expiration_dt: dt.datetime | None = data.get("expiration_date")
    registrar_raw = data.get("registrar")
    if isinstance(registrar_raw, list):
        registrar = str(registrar_raw[0]) if registrar_raw else None
    else:
        registrar = str(registrar_raw) if registrar_raw else None

    if creation_dt is None:
        return WhoisResult(
            status="unavailable",
            domain=domain,
            registrar=registrar,
            expiration_date=expiration_dt.strftime("%Y-%m-%d") if expiration_dt else None,
            risk_level="UNKNOWN",
            message="Domain creation date was not disclosed in WHOIS response.",
        )

    now = dt.datetime.now(dt.timezone.utc)
    age_days = max(0, (now - creation_dt).days)

    if age_days < 30:
        risk: RiskLevel = "HIGH"
        msg = f"Newly registered domain ({age_days} days old) — high phishing risk."
    elif age_days < 180:
        risk = "MEDIUM"
        msg = f"Relatively young domain ({age_days} days old) — proceed with caution."
    else:
        risk = "LOW"
        years = round(age_days / 365.25, 1)
        msg = f"Established domain ({age_days} days / ~{years} yrs old)."

    return WhoisResult(
        status="ok",
        domain=domain,
        creation_date=creation_dt.strftime("%Y-%m-%d"),
        expiration_date=expiration_dt.strftime("%Y-%m-%d") if expiration_dt else None,
        registrar=registrar,
        domain_age_days=age_days,
        risk_level=risk,
        message=msg,
    )


def _format_cert_party(party: tuple[Any, ...] | None) -> str | None:
    if not party:
        return None
    fields: dict[str, str] = {}
    for rdn in party:
        for key, value in rdn:
            fields[key] = value
    org = fields.get("organizationName")
    cn = fields.get("commonName")
    if org and cn and org != cn:
        return f"{org} ({cn})"
    return org or cn or None


def _inspect_ssl_sync(hostname: str, port: int, timeout: float) -> SslResult:
    now = dt.datetime.now(dt.timezone.utc)

    # First attempt verified TLS handshake (checks chain, expiry, and hostname match)
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = _format_cert_party(cert.get("issuer"))
                subject = _format_cert_party(cert.get("subject"))
                not_before_str = cert.get("notBefore")
                not_after_str = cert.get("notAfter")

                not_before = (
                    dt.datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=dt.timezone.utc
                    )
                    if not_before_str
                    else None
                )
                not_after = (
                    dt.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=dt.timezone.utc
                    )
                    if not_after_str
                    else None
                )
                days_left = (not_after - now).days if not_after else None
                is_expired = days_left is not None and days_left < 0

                if is_expired:
                    return SslResult(
                        status="expired",
                        uses_https=True,
                        is_valid=False,
                        hostname_match=True,
                        is_expired=True,
                        issuer=issuer,
                        subject=subject,
                        not_before=not_before.strftime("%Y-%m-%d") if not_before else None,
                        not_after=not_after.strftime("%Y-%m-%d") if not_after else None,
                        days_until_expiry=days_left,
                        risk_level="HIGH",
                        message="SSL/TLS certificate has expired.",
                    )

                risk: RiskLevel = "LOW"
                msg = f"Valid TLS certificate issued by {issuer or 'trusted CA'}."
                if days_left is not None and days_left <= 14:
                    risk = "MEDIUM"
                    msg = f"Valid TLS certificate, but expiring soon ({days_left} days left)."

                return SslResult(
                    status="ok",
                    uses_https=True,
                    is_valid=True,
                    hostname_match=True,
                    is_self_signed=False,
                    is_expired=False,
                    issuer=issuer,
                    subject=subject,
                    not_before=not_before.strftime("%Y-%m-%d") if not_before else None,
                    not_after=not_after.strftime("%Y-%m-%d") if not_after else None,
                    days_until_expiry=days_left,
                    risk_level=risk,
                    message=msg,
                )
    except ssl.SSLCertVerificationError as exc:
        reason = str(exc.verify_message or exc).lower()
        is_self_signed = "self-signed" in reason or "self signed" in reason
        is_expired = "expired" in reason
        hostname_mismatch = "hostname" in reason or "doesn't match" in reason or "ip address mismatch" in reason
        if is_expired:
            msg = "SSL/TLS certificate has expired."
            status = "expired"
        elif is_self_signed:
            msg = "Self-signed SSL/TLS certificate detected (untrusted issuer)."
            status = "invalid"
        elif hostname_mismatch:
            msg = "SSL/TLS certificate hostname does not match target domain."
            status = "invalid"
        else:
            msg = f"SSL/TLS verification failed: {exc.verify_message or 'invalid certificate'}."
            status = "invalid"

        return SslResult(
            status=status,  # type: ignore[arg-type]
            uses_https=True,
            is_valid=False,
            hostname_match=not hostname_mismatch,
            is_self_signed=is_self_signed,
            is_expired=is_expired,
            risk_level="HIGH",
            message=msg,
        )
    except (socket.timeout, TimeoutError):
        return SslResult(
            status="error",
            uses_https=True,
            is_valid=False,
            risk_level="UNKNOWN",
            message=f"TLS handshake timed out after {timeout:.1f}s.",
        )
    except (ConnectionRefusedError, OSError) as exc:
        return SslResult(
            status="error",
            uses_https=True,
            is_valid=False,
            risk_level="MEDIUM",
            message=f"Could not establish TLS connection: {exc.__class__.__name__}.",
        )


async def check_ssl(info: NormalizedUrlInfo, timeout: float = 4.0) -> SslResult:
    """Inspect SSL/TLS certificate validity, issuer, expiry, and hostname match."""
    if info.scheme != "https":
        return SslResult(
            status="missing",
            uses_https=False,
            is_valid=False,
            hostname_match=False,
            risk_level="HIGH",
            message="URL uses unencrypted HTTP without HTTPS/TLS protection.",
        )

    if not await is_safe_outbound_host(info.hostname):
        return SslResult(
            status="skipped",
            uses_https=True,
            risk_level="UNKNOWN",
            message="SSL inspection skipped due to SSRF protection policy.",
        )

    port = info.port or 443
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_inspect_ssl_sync, info.hostname, port, timeout),
            timeout=timeout + 0.5,
        )
    except asyncio.TimeoutError:
        return SslResult(
            status="error",
            uses_https=True,
            is_valid=False,
            risk_level="UNKNOWN",
            message=f"SSL/TLS inspection timed out after {timeout:.1f}s.",
        )


def _is_suspicious_domain(hostname: str) -> bool:
    host = hostname.lower().rstrip(".")
    tld = get_tld(host)
    reg_domain = get_registered_domain(host)
    if tld in SUSPICIOUS_TLDS:
        return True
    if host in URL_SHORTENERS or reg_domain in URL_SHORTENERS:
        return True
    if is_ip_literal(host):
        return True
    typo = compute_typosquatting(host)
    if not typo["is_exact_match"] and float(typo["score"]) >= 0.8:
        return True
    return False


async def trace_redirects(
    info: NormalizedUrlInfo,
    timeout: float = 4.0,
    max_hops: int = 10,
) -> RedirectResult:
    """Safely follow HTTP 3xx redirects without executing JavaScript."""
    current_url = info.normalized_url
    hops: list[RedirectHop] = []
    crossed_domains: list[str] = []
    suspicious_crossed = False

    if not await is_safe_outbound_host(info.hostname):
        return RedirectResult(
            status="blocked",
            hop_count=0,
            final_url=current_url,
            risk_level="UNKNOWN",
            message="Redirect tracing blocked by SSRF protection policy.",
        )

    client_timeout = httpx.Timeout(timeout, connect=min(timeout, 2.5))
    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=client_timeout,
            verify=True,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            for hop_idx in range(1, max_hops + 1):
                parsed = urlparse(current_url)
                host = (parsed.hostname or "").lower().rstrip(".")
                if host not in crossed_domains and host:
                    crossed_domains.append(host)

                if not host or not await is_safe_outbound_host(host):
                    return RedirectResult(
                        status="blocked",
                        hop_count=len(hops),
                        final_url=current_url,
                        crossed_domains=crossed_domains,
                        suspicious_domain_crossed=suspicious_crossed,
                        hops=hops,
                        risk_level="HIGH",
                        message="Redirect chain attempted to reach a restricted internal host.",
                    )

                try:
                    response = await client.head(current_url)
                    if response.status_code in {403, 405, 501}:
                        response = await client.get(current_url)
                except httpx.HTTPStatusError:
                    response = await client.get(current_url)

                is_susp = _is_suspicious_domain(host)
                if is_susp and hop_idx > 1:
                    suspicious_crossed = True

                hops.append(
                    RedirectHop(
                        hop=hop_idx,
                        url=current_url,
                        status_code=response.status_code,
                        domain=host,
                        is_suspicious_domain=is_susp,
                    )
                )

                location = response.headers.get("location")
                if response.status_code in {301, 302, 303, 307, 308} and location:
                    next_url = urljoin(current_url, location)
                    next_scheme = urlparse(next_url).scheme.lower()
                    if next_scheme not in {"http", "https"}:
                        break
                    current_url = next_url
                    continue
                break
    except httpx.TimeoutException:
        return RedirectResult(
            status="error",
            hop_count=max(0, len(hops) - 1),
            final_url=current_url,
            crossed_domains=crossed_domains,
            suspicious_domain_crossed=suspicious_crossed,
            hops=hops,
            risk_level="UNKNOWN",
            message=f"Redirect tracer timed out after {timeout:.1f}s.",
        )
    except Exception as exc:
        logger.debug("Redirect trace failed for %s: %s", info.normalized_url, exc)
        return RedirectResult(
            status="error",
            hop_count=max(0, len(hops) - 1),
            final_url=current_url,
            crossed_domains=crossed_domains,
            suspicious_domain_crossed=suspicious_crossed,
            hops=hops,
            risk_level="UNKNOWN",
            message="Host unreachable or refused connection during redirect trace.",
        )

    redirect_count = max(0, len(hops) - 1)
    if suspicious_crossed or redirect_count >= 4:
        risk: RiskLevel = "HIGH"
        msg = (
            f"Redirected across {redirect_count} hop(s) including suspicious domain(s)."
            if suspicious_crossed
            else f"Excessive redirect chain ({redirect_count} hops)."
        )
    elif redirect_count >= 2 or len(crossed_domains) >= 2:
        risk = "MEDIUM"
        msg = f"Redirected {redirect_count} time(s) across {len(crossed_domains)} domain(s)."
    else:
        risk = "LOW"
        msg = "No suspicious redirects detected." if redirect_count == 0 else "Single direct redirect."

    return RedirectResult(
        status="ok",
        hop_count=redirect_count,
        final_url=current_url,
        crossed_domains=crossed_domains,
        suspicious_domain_crossed=suspicious_crossed,
        hops=hops,
        risk_level=risk,
        message=msg,
    )


def _lookup_dns_sync(hostname: str, registered_domain: str, timeout: float) -> tuple[list[str], list[str]]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = min(timeout, 2.0)
    resolver.lifetime = timeout

    a_records: list[str] = []
    mx_records: list[str] = []

    try:
        answers = resolver.resolve(hostname, "A")
        a_records = [str(r) for r in answers][:6]
    except Exception:
        pass

    target_mx = registered_domain or hostname
    try:
        answers = resolver.resolve(target_mx, "MX")
        mx_records = [str(r.exchange).rstrip(".") for r in answers][:6]
    except Exception:
        pass

    return a_records, mx_records


async def check_dns_and_heuristics(
    info: NormalizedUrlInfo, timeout: float = 4.0
) -> DnsHeuristicResult:
    """Check DNS A/MX records and lexical/domain heuristic risk signals."""
    hostname = info.hostname
    reg_domain = info.registered_domain
    tld = get_tld(hostname)
    raw_ip = is_ip_literal(hostname)
    is_shortener = hostname in URL_SHORTENERS or reg_domain in URL_SHORTENERS
    suspicious_tld = tld in SUSPICIOUS_TLDS
    keywords = find_suspicious_keywords(info.normalized_url)
    typo = compute_typosquatting(hostname)
    typo_score = 0.0 if typo["is_exact_match"] else float(typo["score"])
    closest_brand = None if typo["is_exact_match"] else typo["closest_brand"]

    a_records: list[str] = []
    mx_records: list[str] = []
    dns_status: str = "ok"

    if raw_ip:
        dns_status = "skipped"
        a_records = [hostname]
    else:
        try:
            a_records, mx_records = await asyncio.wait_for(
                asyncio.to_thread(_lookup_dns_sync, hostname, reg_domain, timeout),
                timeout=timeout + 0.5,
            )
            if not a_records and not mx_records:
                dns_status = "partial"
        except Exception:
            dns_status = "error"

    risk_points = 0
    notes: list[str] = []
    if raw_ip:
        risk_points += 3
        notes.append("raw IP address used as host")
    if is_shortener:
        risk_points += 2
        notes.append("URL shortener masks final destination")
    if suspicious_tld:
        risk_points += 2
        notes.append(f"high-risk TLD (.{tld})")
    if typo_score >= 0.78 and closest_brand:
        risk_points += 3
        notes.append(f"possible typosquat of {closest_brand}")
    if len(keywords) >= 2:
        risk_points += 1
        notes.append(f"{len(keywords)} phishing-related keywords")
    if not raw_ip and dns_status == "partial":
        risk_points += 1
        notes.append("no DNS A/MX records resolved")

    if risk_points >= 3:
        risk: RiskLevel = "HIGH"
    elif risk_points >= 1:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    message = (
        "Flagged signals: " + "; ".join(notes) + "."
        if notes
        else "DNS records present with no major heuristic anomalies."
    )

    return DnsHeuristicResult(
        status=dns_status,  # type: ignore[arg-type]
        a_records=a_records,
        mx_records=mx_records,
        has_a_record=len(a_records) > 0,
        has_mx_record=len(mx_records) > 0,
        is_raw_ip=raw_ip,
        is_url_shortener=is_shortener,
        has_suspicious_tld=suspicious_tld,
        tld=tld,
        typosquat_score=round(typo_score, 4),
        closest_brand=closest_brand,
        suspicious_keywords=keywords,
        risk_level=risk,
        message=message,
    )
