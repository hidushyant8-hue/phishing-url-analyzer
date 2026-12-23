import { BrainCircuit } from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  Cell,
  ResponsiveContainer,
} from "recharts";
import type { MlResult } from "../types";

export function MlCard({ ml }: { ml: MlResult }) {
  const pct = Math.round(ml.phishing_probability * 100);
  const barColor = pct >= 70 ? "bg-red-600" : pct >= 40 ? "bg-amber-500" : "bg-emerald-600";
  const badgeStyle =
    pct >= 70
      ? "bg-red-50 border-red-700 text-red-900"
      : pct >= 40
      ? "bg-amber-50 border-amber-600 text-amber-900"
      : "bg-emerald-50 border-emerald-700 text-emerald-900";

  const chartData = ml.top_features.map((f) => ({
    name: f.label.length > 22 ? `${f.label.slice(0, 20)}..` : f.label,
    fullLabel: f.label,
    impact: Math.abs(f.impact),
    direction: f.direction,
    value: f.value,
  }));

  return (
    <div className="industrial-card p-5 flex flex-col">
      <div className="flex items-start justify-between gap-2 pb-3 border-b border-neutral-200">
        <div className="flex items-center gap-2">
          <BrainCircuit className="h-4 w-4 text-neutral-900" />
          <h3 className="text-xs font-mono font-bold uppercase tracking-wider">
            AI/ML Pattern Analysis
          </h3>
        </div>
        <span className={`industrial-badge ${badgeStyle}`}>{ml.prediction}</span>
      </div>

      <div className="mt-4">
        <div className="flex items-baseline justify-between text-xs font-mono mb-1.5">
          <span className="text-neutral-500 uppercase">Phishing Probability</span>
          <span className="text-base font-extrabold text-neutral-950">{pct}%</span>
        </div>
        <div className="h-3 w-full bg-neutral-200 border border-neutral-900/20 overflow-hidden">
          <div
            className={`h-full transition-all duration-500 ${barColor}`}
            style={{ width: `${pct}%` }}
          />
        </div>
        <p className="text-[11px] font-mono text-neutral-500 mt-1">
          Engine: {ml.model_type} ({ml.status})
        </p>
      </div>

      {chartData.length > 0 ? (
        <div className="mt-4">
          <p className="text-[10px] font-mono uppercase tracking-wider text-neutral-500 mb-2">
            Top Contributing Features (Red = Risk, Green = Safe)
          </p>
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={chartData}
                layout="vertical"
                margin={{ top: 0, right: 10, left: 0, bottom: 0 }}
              >
                <XAxis type="number" hide />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={125}
                  tick={{ fontSize: 10, fontFamily: "JetBrains Mono", fill: "#262626" }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: "#f5f5f5" }}
                  contentStyle={{
                    border: "1px solid #171717",
                    borderRadius: 0,
                    fontSize: "11px",
                    fontFamily: "JetBrains Mono",
                  }}
                  formatter={(_val: unknown, _name: unknown, props: { payload?: { fullLabel?: string; value?: number; direction?: string } }) => {
                    const p = props?.payload;
                    return [
                      `val=${p?.value ?? 0} (${p?.direction === "risk" ? "RISK" : "SAFE"})`,
                      p?.fullLabel ?? "Feature",
                    ];
                  }}
                />
                <Bar dataKey="impact" barSize={12}>
                  {chartData.map((entry, index) => (
                    <Cell
                      key={`cell-${index}`}
                      fill={entry.direction === "risk" ? "#dc2626" : "#15803d"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      ) : (
        <p className="mt-4 text-xs font-mono text-neutral-500">
          No dominant feature outliers recorded.
        </p>
      )}
    </div>
  );
}
