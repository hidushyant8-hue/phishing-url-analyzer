import { CalendarClock } from "lucide-react";
import type { RiskLevel, WhoisResult } from "../types";

const RISK_STYLE: Record<RiskLevel, string> = {
  LOW: "bg-emerald-50 border-emerald-700 text-emerald-900",
  MEDIUM: "bg-amber-50 border-amber-600 text-amber-900",
  HIGH: "bg-red-50 border-red-700 text-red-900",
  UNKNOWN: "bg-neutral-100 border-neutral-400 text-neutral-700",
};

export function WhoisCard({ whois }: { whois: WhoisResult }) {
  return (
    <div className="industrial-card p-5 flex flex-col">
      <div className="flex items-start justify-between gap-2 pb-3 border-b border-neutral-200">
        <div className="flex items-center gap-2">
          <CalendarClock className="h-4 w-4 text-neutral-900" />
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider">
            WHOIS / Domain Age
          </h3>
        </div>
        <span className={`industrial-badge ${RISK_STYLE[whois.risk_level]}`}>
          {whois.risk_level}
        </span>
      </div>

      <p className="text-xs text-neutral-700 mt-3 leading-relaxed">{whois.message}</p>

      <dl className="mt-4 space-y-2 text-xs font-mono">
        <div className="flex justify-between gap-4 border-b border-dashed border-neutral-200 pb-1.5">
          <dt className="text-neutral-500">Domain</dt>
          <dd className="text-neutral-950 font-medium truncate">{whois.domain}</dd>
        </div>
        <div className="flex justify-between gap-4 border-b border-dashed border-neutral-200 pb-1.5">
          <dt className="text-neutral-500">Age</dt>
          <dd className="text-neutral-950 font-medium">
            {whois.domain_age_days !== null ? `${whois.domain_age_days.toLocaleString()} days` : "Unavailable"}
          </dd>
        </div>
        <div className="flex justify-between gap-4 border-b border-dashed border-neutral-200 pb-1.5">
          <dt className="text-neutral-500">Created</dt>
          <dd className="text-neutral-950 font-medium">{whois.creation_date ?? "—"}</dd>
        </div>
        <div className="flex justify-between gap-4 border-b border-dashed border-neutral-200 pb-1.5">
          <dt className="text-neutral-500">Expires</dt>
          <dd className="text-neutral-950 font-medium">{whois.expiration_date ?? "—"}</dd>
        </div>
        <div className="flex justify-between gap-4">
          <dt className="text-neutral-500">Registrar</dt>
          <dd className="text-neutral-950 font-medium truncate max-w-[180px]">
            {whois.registrar ?? "—"}
          </dd>
        </div>
      </dl>
    </div>
  );
}
