import { Shield, Cpu, Database, Activity } from "lucide-react";
import type { HealthResponse, StatsResponse } from "../types";

interface HeaderProps {
  health: HealthResponse | null;
  stats: StatsResponse | null;
}

export function Header({ health, stats }: HeaderProps) {
  return (
    <header className="border-b border-neutral-900 bg-white sticky top-0 z-30">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="h-9 w-9 bg-neutral-950 text-white flex items-center justify-center border border-neutral-950">
            <Shield className="h-5 w-5" strokeWidth={2.2} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-base font-extrabold tracking-tight uppercase">
                PhishGuard
              </span>
              <span className="hidden sm:inline-block text-[10px] font-mono uppercase tracking-widest px-1.5 py-0.5 bg-neutral-100 border border-neutral-300 text-neutral-700">
                v{health?.version ?? "1.0.0"}
              </span>
            </div>
            <p className="text-[11px] font-mono text-neutral-500 uppercase tracking-wider leading-none mt-0.5">
              Smart Phishing &amp; Malicious URL Analyzer
            </p>
          </div>
        </div>

        <div className="hidden md:flex items-center gap-5 text-[11px] font-mono uppercase tracking-wider text-neutral-600">
          <div className="flex items-center gap-1.5">
            <span
              className={`h-2 w-2 rounded-full ${
                health ? "bg-emerald-600" : "bg-neutral-400"
              }`}
            />
            <span>{health ? "API ONLINE" : "CONNECTING"}</span>
          </div>

          <div className="flex items-center gap-1.5 border-l border-neutral-200 pl-5">
            <Cpu className="h-3.5 w-3.5 text-neutral-900" />
            <span>
              ML:{" "}
              <strong className="text-neutral-950">
                {health?.model_loaded ? "READY" : health ? "FALLBACK" : "—"}
              </strong>
            </span>
          </div>

          <div className="flex items-center gap-1.5 border-l border-neutral-200 pl-5">
            <Database className="h-3.5 w-3.5 text-neutral-900" />
            <span>
              CACHE:{" "}
              <strong className="text-neutral-950">
                {health?.cache_backend ? health.cache_backend.toUpperCase() : "—"}
              </strong>
            </span>
          </div>

          {stats && (
            <div className="flex items-center gap-1.5 border-l border-neutral-200 pl-5">
              <Activity className="h-3.5 w-3.5 text-neutral-900" />
              <span>
                SCANS: <strong className="text-neutral-950">{stats.total_scanned}</strong>
                {" • "}
                HIT: <strong className="text-neutral-950">{stats.cache_hit_rate}%</strong>
              </span>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
