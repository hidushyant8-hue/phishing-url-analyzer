import { RadialBarChart, RadialBar, PolarAngleAxis, ResponsiveContainer } from "recharts";
import type { Verdict } from "../types";

interface SafetyGaugeProps {
  score: number;
  verdict: Verdict;
}

const VERDICT_STYLES: Record<
  Verdict,
  { fill: string; badge: string; text: string; subtitle: string }
> = {
  SAFE: {
    fill: "#15803d",
    badge: "bg-emerald-50 border-emerald-700 text-emerald-900",
    text: "text-emerald-700",
    subtitle: "Low phishing risk detected",
  },
  SUSPICIOUS: {
    fill: "#ca8a04",
    badge: "bg-amber-50 border-amber-600 text-amber-900",
    text: "text-amber-700",
    subtitle: "Proceed with caution",
  },
  MALICIOUS: {
    fill: "#dc2626",
    badge: "bg-red-50 border-red-700 text-red-900",
    text: "text-red-700",
    subtitle: "High phishing probability",
  },
};

export function SafetyGauge({ score, verdict }: SafetyGaugeProps) {
  const style = VERDICT_STYLES[verdict];
  const data = [{ name: "Safety", value: score, fill: style.fill }];

  return (
    <div className="flex flex-col items-center justify-center p-4">
      <div className="relative w-48 h-40">
        <ResponsiveContainer width="100%" height="100%">
          <RadialBarChart
            cx="50%"
            cy="72%"
            innerRadius="72%"
            outerRadius="100%"
            barSize={16}
            data={data}
            startAngle={180}
            endAngle={0}
          >
            <PolarAngleAxis type="number" domain={[0, 100]} angleAxisId={0} tick={false} />
            <RadialBar
              background={{ fill: "#e5e5e5" }}
              dataKey="value"
              cornerRadius={2}
              isAnimationActive={true}
            />
          </RadialBarChart>
        </ResponsiveContainer>
        <div className="absolute inset-x-0 bottom-5 flex flex-col items-center">
          <span className={`text-4xl font-extrabold font-mono leading-none ${style.text}`}>
            {score}
          </span>
          <span className="text-[10px] font-mono uppercase tracking-widest text-neutral-500 mt-1">
            Safety Score / 100
          </span>
        </div>
      </div>

      <span className={`industrial-badge mt-1 ${style.badge}`}>{verdict}</span>
      <p className="text-xs text-neutral-500 mt-1.5 font-mono">{style.subtitle}</p>
    </div>
  );
}
