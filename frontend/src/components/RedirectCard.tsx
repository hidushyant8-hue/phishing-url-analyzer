import { GitFork, ArrowDown } from "lucide-react";
import type { RedirectResult, RiskLevel } from "../types";

const RISK_STYLE: Record<RiskLevel, string> = {
  LOW: "bg-emerald-50 border-emerald-700 text-emerald-900",
  MEDIUM: "bg-amber-50 border-amber-600 text-amber-900",
  HIGH: "bg-red-50 border-red-700 text-red-900",
  UNKNOWN: "bg-neutral-100 border-neutral-400 text-neutral-700",
};

export function RedirectCard({ redirects }: { redirects: RedirectResult }) {
  return (
    <div className="industrial-card p-5 flex flex-col">
      <div className="flex items-start justify-between gap-2 pb-3 border-b border-neutral-200">
        <div className="flex items-center gap-2">
          <GitFork className="h-4 w-4 text-neutral-900" />
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider">
            Redirect Chain
          </h3>
        </div>
        <span className={`industrial-badge ${RISK_STYLE[redirects.risk_level]}`}>
          {redirects.hop_count} HOPS
        </span>
      </div>

      <p className="text-xs text-neutral-700 mt-3 leading-relaxed">{redirects.message}</p>

      {redirects.hops.length > 0 ? (
        <div className="mt-4 space-y-1.5">
          {redirects.hops.map((hop, idx) => (
            <div key={`${hop.hop}-${hop.url}`}>
              <div
                className={`p-2 border text-[11px] font-mono ${
                  hop.is_suspicious_domain
                    ? "bg-red-50 border-red-400 text-red-950"
                    : "bg-neutral-50 border-neutral-300 text-neutral-800"
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-0.5">
                  <span className="font-bold">HOP {hop.hop}</span>
                  <span className="px-1.5 py-0.2 bg-white border border-neutral-300 text-[10px]">
                    HTTP {hop.status_code}
                  </span>
                </div>
                <p className="break-all leading-snug text-neutral-700">{hop.url}</p>
              </div>
              {idx < redirects.hops.length - 1 && (
                <div className="flex justify-center py-0.5">
                  <ArrowDown className="h-3 w-3 text-neutral-400" />
                </div>
              )}
            </div>
          ))}
        </div>
      ) : (
        <div className="mt-4 p-3 bg-neutral-50 border border-dashed border-neutral-300 text-xs font-mono text-neutral-600">
          Final URL: <span className="break-all text-neutral-900">{redirects.final_url}</span>
        </div>
      )}
    </div>
  );
}
