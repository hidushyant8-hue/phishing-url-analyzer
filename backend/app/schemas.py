"""Pydantic v2 schemas for PhishGuard API requests and responses."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field

RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "UNKNOWN"]
Verdict = Literal["SAFE", "SUSPICIOUS", "MALICIOUS"]


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="Target URL to analyze")


class WhoisResult(BaseModel):
    status: Literal["ok", "unavailable", "error", "skipped"] = "ok"
    domain: str
    creation_date: str | None = None
    expiration_date: str | None = None
    registrar: str | None = None
    domain_age_days: int | None = None
    risk_level: RiskLevel = "UNKNOWN"
    message: str = ""


class SslResult(BaseModel):
    status: Literal["ok", "missing", "invalid", "expired", "error", "skipped"] = "ok"
    uses_https: bool = False
    is_valid: bool = False
    hostname_match: bool = False
    is_self_signed: bool = False
    is_expired: bool = False
    issuer: str | None = None
    subject: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    days_until_expiry: int | None = None
    risk_level: RiskLevel = "UNKNOWN"
    message: str = ""


class RedirectHop(BaseModel):
    hop: int
    url: str
    status_code: int
    domain: str
    is_suspicious_domain: bool = False


class RedirectResult(BaseModel):
    status: Literal["ok", "error", "blocked", "skipped"] = "ok"
    hop_count: int = 0
    final_url: str
    crossed_domains: list[str] = Field(default_factory=list)
    suspicious_domain_crossed: bool = False
    hops: list[RedirectHop] = Field(default_factory=list)
    risk_level: RiskLevel = "LOW"
    message: str = ""


class DnsHeuristicResult(BaseModel):
    status: Literal["ok", "partial", "error", "skipped"] = "ok"
    a_records: list[str] = Field(default_factory=list)
    mx_records: list[str] = Field(default_factory=list)
    has_a_record: bool = False
    has_mx_record: bool = False
    is_raw_ip: bool = False
    is_url_shortener: bool = False
    has_suspicious_tld: bool = False
    tld: str = ""
    typosquat_score: float = 0.0
    closest_brand: str | None = None
    suspicious_keywords: list[str] = Field(default_factory=list)
    risk_level: RiskLevel = "LOW"
    message: str = ""


class FeatureContribution(BaseModel):
    feature: str
    label: str
    value: float
    impact: float = Field(..., description="Positive values push toward phishing risk")
    direction: Literal["risk", "safe"]


class MlResult(BaseModel):
    status: Literal["ok", "fallback", "error"] = "ok"
    model_type: str = "RandomForestClassifier"
    phishing_probability: float = Field(..., ge=0.0, le=1.0)
    prediction: Literal["BENIGN", "PHISHING"]
    top_features: list[FeatureContribution] = Field(default_factory=list)
    raw_features: dict[str, float] = Field(default_factory=dict)


class ScanReport(BaseModel):
    scan_id: str
    url: str
    normalized_url: str
    url_hash: str
    hostname: str
    registered_domain: str
    safety_score: int = Field(..., ge=0, le=100)
    verdict: Verdict
    cache_hit: bool
    cache_backend: Literal["redis", "memory"]
    scan_time_ms: float
    scanned_at: str
    reasons: list[str] = Field(default_factory=list)
    whois: WhoisResult
    ssl: SslResult
    redirects: RedirectResult
    dns_heuristics: DnsHeuristicResult
    ml: MlResult


class HistoryItem(BaseModel):
    scan_id: str
    url: str
    normalized_url: str
    hostname: str
    safety_score: int
    verdict: Verdict
    phishing_probability: float
    cache_hit: bool
    scan_time_ms: float
    scanned_at: str
    report: ScanReport | None = None


class StatsResponse(BaseModel):
    total_scanned: int
    safe_count: int
    suspicious_count: int
    malicious_count: int
    cache_hits: int
    cache_hit_rate: float
    avg_scan_time_ms: float


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str
    model_loaded: bool
    model_type: str
    model_metrics: dict[str, float | int] = Field(default_factory=dict)
    cache_backend: Literal["redis", "memory"]
    cache_ttl_seconds: int
