import { History, ArrowUpRight, Zap, Radio } from "lucide-react";
import type { HistoryItem, Verdict } from "../types";

interface HistoryTableProps {
  items: HistoryItem[];
  onSelect: (item: HistoryItem) => void;
  activeScanId?: string;
}

const VERDICT_BADGE: Record<Verdict, string> = {
  SAFE: "bg-emerald-50 border-emerald-700 text-emerald-900",
  SUSPICIOUS: "bg-amber-50 border-amber-600 text-amber-900",
  MALICIOUS: "bg-red-50 border-red-700 text-red-900",
};

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleString(undefined, {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export function HistoryTable({ items, onSelect, activeScanId }: HistoryTableProps) {
  return (
    <section className="industrial-card">
      <div className="px-5 py-4 border-b border-neutral-900 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4 text-neutral-900" />
          <h2 className="text-xs font-mono font-bold uppercase tracking-wider">
            Recent Scans History (SQLite Persisted)
          </h2>
        </div>
        <span className="text-[11px] font-mono text-neutral-500 uppercase">
          Showing last {items.length} scans
        </span>
      </div>

      {items.length === 0 ? (
        <div className="p-8 text-center text-xs font-mono text-neutral-500">
          No scans recorded yet. Run a scan above to populate persistent history.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-neutral-50 border-b border-neutral-300 text-[10px] font-mono uppercase tracking-wider text-neutral-500">
                <th className="py-2.5 px-4 font-semibold">Timestamp</th>
                <th className="py-2.5 px-4 font-semibold">URL</th>
                <th className="py-2.5 px-4 font-semibold text-center">Score</th>
                <th className="py-2.5 px-4 font-semibold">Verdict</th>
                <th className="py-2.5 px-4 font-semibold">Cache / Latency</th>
                <th className="py-2.5 px-4 font-semibold text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-neutral-200 text-xs font-mono">
              {items.map((item) => {
                const isActive = item.scan_id === activeScanId;
                return (
                  <tr
                    key={item.scan_id}
                    onClick={() => onSelect(item)}
                    className={`cursor-pointer transition-colors ${
                      isActive ? "bg-neutral-100" : "hover:bg-neutral-50"
                    }`}
                  >
                    <td className="py-2.5 px-4 whitespace-nowrap text-neutral-600">
                      {formatTime(item.scanned_at)}
                    </td>
                    <td className="py-2.5 px-4 max-w-xs sm:max-w-md truncate text-neutral-950 font-medium">
                      {item.normalized_url}
                    </td>
                    <td className="py-2.5 px-4 text-center font-bold text-neutral-950">
                      {item.safety_score}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className={`industrial-badge ${VERDICT_BADGE[item.verdict]}`}>
                        {item.verdict}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap text-neutral-600">
                      <span className="inline-flex items-center gap-1">
                        {item.cache_hit ? (
                          <Zap className="h-3 w-3 text-emerald-700" />
                        ) : (
                          <Radio className="h-3 w-3 text-neutral-500" />
                        )}
                        {item.scan_time_ms.toFixed(0)} ms •{" "}
                        {item.cache_hit ? "CACHED" : "LIVE"}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-neutral-900 underline underline-offset-2">
                        Open
                        <ArrowUpRight className="h-3 w-3" />
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
