"""Lexical URL feature extractor for PhishGuard AI/ML classifier."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

TOP_BRANDS: list[str] = [
    "google.com",
    "microsoft.com",
    "paypal.com",
    "apple.com",
    "amazon.com",
    "github.com",
    "facebook.com",
    "netflix.com",
    "linkedin.com",
    "chase.com",
    "wellsfargo.com",
    "bankofamerica.com",
    "dropbox.com",
    "adobe.com",
    "stripe.com",
    "cloudflare.com",
    "instagram.com",
    "yahoo.com",
    "outlook.com",
    "shopify.com",
]

SUSPICIOUS_KEYWORDS: list[str] = [
    "login",
    "signin",
    "verify",
    "secure",
    "update",
    "account",
    "bank",
    "paypal",
    "password",
    "confirm",
    "wallet",
    "support",
    "billing",
    "unlock",
    "suspend",
    "alert",
    "credential",
    "reset",
    "oauth",
    "auth",
]

SUSPICIOUS_TLDS: set[str] = {
    "xyz",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "top",
    "zip",
    "mov",
    "click",
    "link",
    "buzz",
    "work",
    "loan",
    "rest",
    "country",
    "stream",
    "icu",
    "cam",
    "sbs",
    "cfd",
    "cyou",
    "fit",
}

URL_SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "tiny.cc",
    "bl.ink",
    "s.id",
}

FEATURE_NAMES: list[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "question_count",
    "equals_count",
    "percent_count",
    "digit_count",
    "digit_ratio",
    "subdomain_count",
    "domain_entropy",
    "url_entropy",
    "has_ip_address",
    "has_https_scheme",
    "https_token_in_domain",
    "suspicious_keyword_count",
    "has_suspicious_tld",
    "is_url_shortener",
    "typosquat_score",
    "query_length",
    "slash_count",
    "non_ascii_count",
]

FEATURE_LABELS: dict[str, str] = {
    "url_length": "URL length",
    "hostname_length": "Hostname length",
    "path_length": "Path length",
    "dot_count": "Dot count",
    "hyphen_count": "Hyphen count",
    "at_count": "'@' symbol count",
    "question_count": "'?' query count",
    "equals_count": "'=' parameter count",
    "percent_count": "'%' encoding count",
    "digit_count": "Digit count",
    "digit_ratio": "Digit-to-length ratio",
    "subdomain_count": "Subdomain depth",
    "domain_entropy": "Hostname entropy",
    "url_entropy": "Full URL entropy",
    "has_ip_address": "Raw IP address host",
    "has_https_scheme": "Uses HTTPS scheme",
    "https_token_in_domain": "'https' token inside domain",
    "suspicious_keyword_count": "Phishing keyword hits",
    "has_suspicious_tld": "High-risk TLD",
    "is_url_shortener": "URL shortener domain",
    "typosquat_score": "Brand typosquatting similarity",
    "query_length": "Query string length",
    "slash_count": "Path slash depth",
    "non_ascii_count": "Non-ASCII / punycode risk",
}

MULTI_PART_TLDS = {
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.in",
    "net.in",
    "org.in",
    "co.jp",
    "co.nz",
    "com.br",
}


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_ip_address(hostname: str) -> bool:
    if not hostname:
        return False
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def get_registered_domain(hostname: str) -> str:
    """Extract the registrable domain (best-effort without external PSL fetch)."""
    host = hostname.lower().rstrip(".")
    if not host or _is_ip_address(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    tail_two = ".".join(parts[-2:])
    if tail_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail_two


def get_tld(hostname: str) -> str:
    host = hostname.lower().rstrip(".")
    if not host or _is_ip_address(host):
        return ""
    parts = host.split(".")
    return parts[-1] if len(parts) >= 2 else ""


def _levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(text: str) -> str:
    """Replace common leetspeak/homoglyph substitutions used in typosquatting."""
    table = str.maketrans(
        {
            "0": "o",
            "1": "l",
            "!": "l",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "8": "b",
            "@": "a",
        }
    )
    return text.translate(table).replace("rn", "m").replace("vv", "w")


def compute_typosquatting(hostname: str) -> dict[str, Any]:
    """Compare the hostname/registered domain against top legitimate brands.

    Returns exact-match status (score 0.0 for the legitimate domain itself),
    highest similarity score against a spoofed brand, and the closest brand.
    """
    host = hostname.lower().rstrip(".")
    if not host or _is_ip_address(host):
        return {"score": 0.0, "closest_brand": None, "is_exact_match": False}

    reg_domain = get_registered_domain(host)
    if reg_domain in TOP_BRANDS:
        return {"score": 0.0, "closest_brand": reg_domain, "is_exact_match": True}

    reg_label = reg_domain.split(".")[0]
    reg_label_norm = _normalize_homoglyphs(reg_label)

    # Check if a brand name is embedded inside the hostname/subdomain
    subdomain_tokens = set(re.split(r"[.\-_]+", host))

    best_score = 0.0
    best_brand: str | None = None

    for brand in TOP_BRANDS:
        brand_label = brand.split(".")[0]
        # Exact registered domain mismatch, check Levenshtein similarity on SLD label
        dist_raw = _levenshtein_distance(reg_label, brand_label)
        dist_norm = _levenshtein_distance(reg_label_norm, brand_label)
        min_dist = min(dist_raw, dist_norm)
        max_len = max(len(reg_label), len(brand_label), 1)
        sim = 1.0 - (min_dist / max_len)

        # Boost if homoglyph normalization turns it into an exact match
        if reg_label_norm == brand_label and reg_domain != brand:
            sim = max(sim, 0.96)

        # Check brand name appearing in subdomain/hyphenated impersonation (e.g. paypal-secure-login.xyz)
        if brand_label in subdomain_tokens and reg_domain != brand:
            sim = max(sim, 0.88)
        elif brand_label in reg_label and reg_label != brand_label and len(brand_label) >= 5:
            sim = max(sim, 0.82)

        # Ignore weak unrelated similarity
        if sim > best_score:
            best_score = sim
            best_brand = brand

    # Suppress noise below 0.65 similarity
    if best_score < 0.65:
        return {"score": round(best_score, 4), "closest_brand": None, "is_exact_match": False}

    return {
        "score": round(min(best_score, 1.0), 4),
        "closest_brand": best_brand,
        "is_exact_match": False,
    }


def extract_features(url: str) -> dict[str, float]:
    """Extract quantitative lexical features from a URL without network access."""
    raw = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", raw):
        raw = f"http://{raw}"

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or ""
    query = parsed.query or ""

    url_lower = raw.lower()
    url_len = len(raw)
    host_len = len(hostname)
    path_len = len(path)
    query_len = len(query)

    dot_count = raw.count(".")
    hyphen_count = raw.count("-")
    at_count = raw.count("@")
    question_count = raw.count("?")
    equals_count = raw.count("=")
    percent_count = raw.count("%")
    digit_count = sum(ch.isdigit() for ch in raw)
    digit_ratio = digit_count / max(url_len, 1)
    slash_count = path.count("/")
    non_ascii_count = sum(ord(ch) > 127 for ch in raw)

    has_ip = 1.0 if _is_ip_address(hostname) else 0.0
    reg_domain = get_registered_domain(hostname)
    tld = get_tld(hostname)

    if has_ip or not hostname:
        subdomain_count = 0.0
    else:
        host_parts = hostname.split(".")
        reg_parts = reg_domain.split(".")
        subdomain_count = float(max(0, len(host_parts) - len(reg_parts)))

    domain_entropy = shannon_entropy(hostname)
    url_entropy = shannon_entropy(raw)
    has_https_scheme = 1.0 if scheme == "https" else 0.0
    https_token_in_domain = 1.0 if "https" in hostname else 0.0

    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)
    has_suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0
    is_shortener = 1.0 if (hostname in URL_SHORTENERS or reg_domain in URL_SHORTENERS) else 0.0

    typo = compute_typosquatting(hostname)
    typosquat_score = float(typo["score"]) if not typo["is_exact_match"] else 0.0

    return {
        "url_length": float(url_len),
        "hostname_length": float(host_len),
        "path_length": float(path_len),
        "dot_count": float(dot_count),
        "hyphen_count": float(hyphen_count),
        "at_count": float(at_count),
        "question_count": float(question_count),
        "equals_count": float(equals_count),
        "percent_count": float(percent_count),
        "digit_count": float(digit_count),
        "digit_ratio": round(digit_ratio, 5),
        "subdomain_count": subdomain_count,
        "domain_entropy": round(domain_entropy, 5),
        "url_entropy": round(url_entropy, 5),
        "has_ip_address": has_ip,
        "has_https_scheme": has_https_scheme,
        "https_token_in_domain": https_token_in_domain,
        "suspicious_keyword_count": float(keyword_hits),
        "has_suspicious_tld": has_suspicious_tld,
        "is_url_shortener": is_shortener,
        "typosquat_score": round(typosquat_score, 5),
        "query_length": float(query_len),
        "slash_count": float(slash_count),
        "non_ascii_count": float(non_ascii_count),
    }


def features_to_vector(features: dict[str, float]) -> list[float]:
    """Convert feature dict to ordered numeric vector matching FEATURE_NAMES."""
    return [float(features.get(name, 0.0)) for name in FEATURE_NAMES]


def find_suspicious_keywords(url: str) -> list[str]:
    url_lower = url.lower()
    return [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
