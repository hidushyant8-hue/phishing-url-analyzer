"""URL validation, normalization, hashing, and SSRF protection utilities."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlparse, urlunparse

from ml.features import get_registered_domain

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
}


class InvalidUrlError(ValueError):
    """Raised when a user-supplied URL fails validation or safety checks."""


@dataclass(frozen=True)
class NormalizedUrlInfo:
    original_url: str
    normalized_url: str
    url_hash: str
    scheme: str
    hostname: str
    port: int | None
    registered_domain: str


def is_ip_literal(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def is_forbidden_ip(ip_str: str) -> bool:
    """Return True if an IP belongs to private, loopback, link-local, or reserved space."""
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def assert_safe_hostname_sync(hostname: str) -> None:
    """Block localhost, private IP literals, and hostnames resolving to internal IPs."""
    host = hostname.lower().rstrip(".")
    if not host:
        raise InvalidUrlError("URL must include a valid hostname.")

    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".local"):
        raise InvalidUrlError("Scanning local or internal hostnames is blocked for SSRF protection.")

    if is_ip_literal(host):
        if is_forbidden_ip(host):
            raise InvalidUrlError("Scanning private, loopback, or reserved IP addresses is blocked.")
        return

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        # Unresolvable domains may still be analyzed lexically by ML & heuristics
        return

    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            resolved_ip = sockaddr[0]
            if is_forbidden_ip(resolved_ip):
                raise InvalidUrlError(
                    f"Hostname '{host}' resolves to a restricted internal IP address."
                )


async def is_safe_outbound_host(hostname: str) -> bool:
    """Non-blocking SSRF check used before opening outbound sockets/HTTP connections."""
    try:
        await asyncio.wait_for(asyncio.to_thread(assert_safe_hostname_sync, hostname), timeout=2.5)
        return True
    except (InvalidUrlError, asyncio.TimeoutError):
        return False


def validate_and_normalize_url(raw_url: str) -> NormalizedUrlInfo:
    """Validate syntax, normalize URL, enforce scheme allowlist, and compute SHA-256 hash."""
    if not raw_url or not isinstance(raw_url, str):
        raise InvalidUrlError("URL cannot be empty.")

    candidate = raw_url.strip()
    if len(candidate) > 2048:
        raise InvalidUrlError("URL exceeds maximum allowed length (2048 characters).")

    if any(ch.isspace() for ch in candidate):
        raise InvalidUrlError("URL must not contain whitespace.")

    # Auto-prepend https:// if user omits scheme (e.g. "github.com")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", candidate):
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise InvalidUrlError("Only http:// and https:// URLs are supported.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise InvalidUrlError("URL must contain a valid hostname.")

    # Basic hostname sanity check
    if not is_ip_literal(hostname) and "." not in hostname:
        raise InvalidUrlError("Please enter a valid domain name (e.g., https://example.com).")

    # Block obvious SSRF targets immediately on request validation
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".localhost") or hostname.endswith(".local"):
        raise InvalidUrlError("Scanning localhost or internal domains is blocked for security.")
    if is_ip_literal(hostname) and is_forbidden_ip(hostname):
        raise InvalidUrlError("Scanning private, loopback, or reserved IP addresses is blocked.")

    # Preserve non-default port
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = hostname
    if ":" in hostname and not hostname.startswith("["):
        netloc = f"[{hostname}]"
    if port and port != default_port:
        netloc = f"{netloc}:{port}"

    # Strip fragment and trailing slashes on path for canonical cache keys
    path = parsed.path or ""
    if path == "/":
        path = ""
    elif path.endswith("/"):
        path = path.rstrip("/")

    # Normalize query without changing semantic parameter order
    query = parsed.query or ""

    normalized = urlunparse((scheme, netloc, path, "", query, ""))
    url_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    reg_domain = get_registered_domain(hostname)

    return NormalizedUrlInfo(
        original_url=raw_url.strip(),
        normalized_url=normalized,
        url_hash=url_hash,
        scheme=scheme,
        hostname=hostname,
        port=port,
        registered_domain=reg_domain,
    )
