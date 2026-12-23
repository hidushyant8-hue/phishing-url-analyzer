import { Globe, AlertTriangle, CheckCircle2 } from "lucide-react";
import type { DnsHeuristicResult } from "../types";

export function DnsSignalsCard({ dns }: { dns: DnsHeuristicResult }) {
  const flags = [
    { label: "Raw IP Host", active: dns.is_raw_ip },
    { label: "URL Shortener", active: dns.is_url_shortener },
    { label: `High-Risk TLD (.${dns.tld || "n/a"})`, active: dns.has_suspicious_tld },
    {
      label: dns.closest_brand
        ? `Typosquat (${dns.closest_brand}: ${(dns.typosquat_score * 100).toFixed(0)}%)`
        : "Typosquatting",
      active: dns.typosquat_score >= 0.78,
    },
  ];

  return (
    <div className="industrial-card p-5">
      <div className="flex items-center justify-between pb-3 border-b border-neutral-200">
        <div className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-neutral-900" />
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider">
            DNS Records &amp; Heuristic Signals
          </h3>
        </div>
        <span className="text-[11px] font-mono text-neutral-500 uppercase">
          A: {dns.a_records.length} • MX: {dns.mx_records.length}
        </span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5 mt-4">
        <div>
          <p className="text-[10px] font-mono uppercase tracking-wider text-neutral-500 mb-2">
            Heuristic Flags
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {flags.map((flag) => (
              <div
                key={flag.label}
                className={`flex items-center gap-2 px-2.5 py-2 border text-xs font-mono ${
                  flag.active
                    ? "bg-red-50 border-red-400 text-red-900 font-semibold"
                    : "bg-neutral-50 border-neutral-200 text-neutral-600"
                }`}
              >
                {flag.active ? (
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-red-700" />
                ) : (
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-700" />
                )}
                <span className="truncate">{flag.label}</span>
              </div>
            ))}
          </div>
          {dns.suspicious_keywords.length > 0 && (
            <div className="mt-3 flex flex-wrap gap-1.5 items-center">
              <span className="text-[10px] font-mono uppercase text-neutral-500 mr-1">
                Keywords:
              </span>
              {dns.suspicious_keywords.map((kw) => (
                <span
                  key={kw}
                  className="px-1.5 py-0.5 text-[10px] font-mono bg-amber-50 border border-amber-400 text-amber-900"
                >
                  {kw}
                </span>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-2 text-xs font-mono">
          <p className="text-[10px] font-mono uppercase tracking-wider text-neutral-500">
            DNS Resolution
          </p>
          <div className="p-2.5 bg-neutral-50 border border-neutral-200">
            <span className="text-neutral-500 block text-[10px] uppercase">A Records</span>
            <span className="text-neutral-900 break-all">
              {dns.a_records.length > 0 ? dns.a_records.join(", ") : "None resolved"}
            </span>
          </div>
          <div className="p-2.5 bg-neutral-50 border border-neutral-200">
            <span className="text-neutral-500 block text-[10px] uppercase">MX Records</span>
            <span className="text-neutral-900 break-all">
              {dns.mx_records.length > 0 ? dns.mx_records.join(", ") : "None resolved"}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
