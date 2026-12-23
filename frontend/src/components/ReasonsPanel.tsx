import { Info, ShieldAlert, ShieldCheck } from "lucide-react";
import type { Verdict } from "../types";

interface ReasonsPanelProps {
  reasons: string[];
  verdict: Verdict;
}

export function ReasonsPanel({ reasons, verdict }: ReasonsPanelProps) {
  const isSafe = verdict === "SAFE";
  const Icon = isSafe ? ShieldCheck : ShieldAlert;

  return (
    <div className="flex flex-col justify-center">
      <div className="flex items-center gap-2 mb-3">
        <Info className="h-4 w-4 text-neutral-900" />
        <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-neutral-900">
          {isSafe ? "Assessment Summary" : "Why We Flagged This"}
        </h3>
      </div>

      <ul className="space-y-2">
        {reasons.map((reason, idx) => (
          <li
            key={idx}
            className="flex items-start gap-2.5 text-sm text-neutral-800 bg-neutral-50 border border-neutral-200 px-3 py-2"
          >
            <Icon
              className={`h-4 w-4 mt-0.5 shrink-0 ${
                isSafe ? "text-emerald-700" : verdict === "SUSPICIOUS" ? "text-amber-700" : "text-red-700"
              }`}
            />
            <span>{reason}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
