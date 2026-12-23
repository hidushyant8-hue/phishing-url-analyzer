import { Lock, ShieldAlert } from "lucide-react";
import type { RiskLevel, SslResult } from "../types";

const RISK_STYLE: Record<RiskLevel, string> = {
  LOW: "bg-emerald-50 border-emerald-700 text-emerald-900",
  MEDIUM: "bg-amber-50 border-amber-600 text-amber-900",
  HIGH: "bg-red-50 border-red-700 text-red-900",
  UNKNOWN: "bg-neutral-100 border-neutral-400 text-neutral-700",
};

export function SslCard({ ssl }: { ssl: SslResult }) {
  const Icon = ssl.is_valid ? Lock : ShieldAlert;

  return (
    <div className="industrial-card p-5 flex flex-col">
      <div className="flex items-start justify-between gap-2 pb-3 border-b border-neutral-200">
        <div className="flex items-center gap-2">
          <Icon className="h-4 w-4 text-neutral-900" />
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider">
            SSL/TLS Certificate
          </h3>
        </div>
        <span className={`industrial-badge ${RISK_STYLE[ssl.risk_level]}`}>{ssl.risk_level}</span>
      </div>

      <p className="text-xs text-neutral-700 mt-3 leading-relaxed">{ssl.message}</p>

      <dl className="mt-4 space-y-2 text-xs font-mono">
        <div className="flex justify-between gap-4 border-b border-dashed border-neutral-200 pb-1.5">
          <dt className="text-neutral-500">HTTPS</dt>
          <dd className="text-neutral-950 font-medium">{ssl.uses_https ? "YES" : "NO"}</dd>
        </div>
        <div className="flex justify-between gap-4 border-b border-dashed border-neutral-200 pb-1.5">
          <dt className="text-neutral-500">Valid Chain</dt>
          <dd className={ssl.is_valid ? "text-emerald-700 font-semibold" : "text-red-700 font-semibold"}>
            {ssl.is_valid ? "VERIFIED" : ssl.status.toUpperCase()}
          </dd>
        </div>
        <div className="flex justify-between gap-4 border-b border-dashed border-neutral-200 pb-1.5">
          <dt className="text-neutral-500">Hostname Match</dt>
          <dd className="text-neutral-950 font-medium">
            {ssl.uses_https ? (ssl.hostname_match ? "MATCH" : "MISMATCH") : "N/A"}
          </dd>
        </div>
        <div className="flex justify-between gap-4 border-b border-dashed border-neutral-200 pb-1.5">
          <dt className="text-neutral-500">Issuer</dt>
          <dd className="text-neutral-950 font-medium truncate max-w-[180px]">
            {ssl.issuer ?? "—"}
          </dd>
        </div>
        <div className="flex justify-between gap-4">
          <dt className="text-neutral-500">Expires</dt>
          <dd className="text-neutral-950 font-medium">
            {ssl.not_after
              ? `${ssl.not_after}${ssl.days_until_expiry !== null ? ` (${ssl.days_until_expiry}d)` : ""}`
              : "—"}
          </dd>
        </div>
      </dl>
    </div>
  );
}
