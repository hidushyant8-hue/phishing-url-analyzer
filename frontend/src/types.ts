export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "UNKNOWN";
export type Verdict = "SAFE" | "SUSPICIOUS" | "MALICIOUS";

export interface WhoisResult {
  status: "ok" | "unavailable" | "error" | "skipped";
  domain: string;
  creation_date: string | null;
  expiration_date: string | null;
  registrar: string | null;
  domain_age_days: number | null;
  risk_level: RiskLevel;
  message: string;
}

export interface SslResult {
  status: "ok" | "missing" | "invalid" | "expired" | "error" | "skipped";
  uses_https: boolean;
  is_valid: boolean;
  hostname_match: boolean;
  is_self_signed: boolean;
  is_expired: boolean;
  issuer: string | null;
  subject: string | null;
  not_before: string | null;
  not_after: string | null;
  days_until_expiry: number | null;
  risk_level: RiskLevel;
  message: string;
}

export interface RedirectHop {
  hop: number;
  url: string;
  status_code: number;
  domain: string;
  is_suspicious_domain: boolean;
}

export interface RedirectResult {
  status: "ok" | "error" | "blocked" | "skipped";
  hop_count: number;
  final_url: string;
  crossed_domains: string[];
  suspicious_domain_crossed: boolean;
  hops: RedirectHop[];
  risk_level: RiskLevel;
  message: string;
}

export interface DnsHeuristicResult {
  status: "ok" | "partial" | "error" | "skipped";
  a_records: string[];
  mx_records: string[];
  has_a_record: boolean;
  has_mx_record: boolean;
  is_raw_ip: boolean;
  is_url_shortener: boolean;
  has_suspicious_tld: boolean;
  tld: string;
  typosquat_score: number;
  closest_brand: string | null;
  suspicious_keywords: string[];
  risk_level: RiskLevel;
  message: string;
}

export interface FeatureContribution {
  feature: string;
  label: string;
  value: number;
  impact: number;
  direction: "risk" | "safe";
}

export interface MlResult {
  status: "ok" | "fallback" | "error";
  model_type: string;
  phishing_probability: number;
  prediction: "BENIGN" | "PHISHING";
  top_features: FeatureContribution[];
  raw_features: Record<string, number>;
}

export interface ScanReport {
  scan_id: string;
  url: string;
  normalized_url: string;
  url_hash: string;
  hostname: string;
  registered_domain: string;
  safety_score: number;
  verdict: Verdict;
  cache_hit: boolean;
  cache_backend: "redis" | "memory";
  scan_time_ms: number;
  scanned_at: string;
  reasons: string[];
  whois: WhoisResult;
  ssl: SslResult;
  redirects: RedirectResult;
  dns_heuristics: DnsHeuristicResult;
  ml: MlResult;
}

export interface HistoryItem {
  scan_id: string;
  url: string;
  normalized_url: string;
  hostname: string;
  safety_score: number;
  verdict: Verdict;
  phishing_probability: number;
  cache_hit: boolean;
  scan_time_ms: number;
  scanned_at: string;
  report: ScanReport | null;
}

export interface StatsResponse {
  total_scanned: number;
  safe_count: number;
  suspicious_count: number;
  malicious_count: number;
  cache_hits: number;
  cache_hit_rate: number;
  avg_scan_time_ms: number;
}

export interface HealthResponse {
  status: "ok";
  service: string;
  version: string;
  model_loaded: boolean;
  model_type: string;
  model_metrics: Record<string, number>;
  cache_backend: "redis" | "memory";
  cache_ttl_seconds: number;
}
