import { useCallback, useEffect, useState } from "react";
import { Zap, Radio, Hash, ShieldCheck, AlertTriangle, Skull, Clock } from "lucide-react";
import { fetchHealth, fetchHistory, fetchStats, scanUrl } from "./api";
import type { HealthResponse, HistoryItem, ScanReport, StatsResponse } from "./types";
import { Header } from "./components/Header";
import { ScanBar } from "./components/ScanBar";
import { SafetyGauge } from "./components/SafetyGauge";
import { ReasonsPanel } from "./components/ReasonsPanel";
import { WhoisCard } from "./components/WhoisCard";
import { SslCard } from "./components/SslCard";
import { RedirectCard } from "./components/RedirectCard";
import { MlCard } from "./components/MlCard";
import { DnsSignalsCard } from "./components/DnsSignalsCard";
import { HistoryTable } from "./components/HistoryTable";

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refreshMeta = useCallback(async () => {
    const [h, s, hist] = await Promise.allSettled([
      fetchHealth(),
      fetchStats(),
      fetchHistory(20),
    ]);
    if (h.status === "fulfilled") setHealth(h.value);
    if (s.status === "fulfilled") setStats(s.value);
    if (hist.status === "fulfilled") setHistory(hist.value);
  }, []);

  useEffect(() => {
    void refreshMeta();
  }, [refreshMeta]);

  const handleScan = async (url: string) => {
    setIsLoading(true);
    setError(null);
    try {
      const result = await scanUrl(url);
      setReport(result);
      void refreshMeta();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze URL.");
    } finally {
      setIsLoading(false);
    }
  };

  const handleSelectHistory = (item: HistoryItem) => {
    if (item.report) {
      setReport(item.report);
      setError(null);
      window.scrollTo({ top: 0, behavior: "smooth" });
    } else {
      void handleScan(item.normalized_url);
    }
  };

  return (
    <div className="min-h-screen flex flex-col">
      <Header health={health} stats={stats} />

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-8 space-y-6">
        <ScanBar onScan={handleScan} isLoading={isLoading} error={error} />

        {/* Telemetry Summary Strip */}
        {stats && (
          <section className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="industrial-card px-4 py-3 flex items-center justify-between">
              <div>
                <p className="text-[10px] font-mono uppercase tracking-wider text-neutral-500">
                  Total Scanned
                </p>
                <p className="text-xl font-extrabold font-mono text-neutral-950 mt-0.5">
                  {stats.total_scanned}
                </p>
              </div>
              <Clock className="h-4 w-4 text-neutral-400" />
            </div>
            <div className="industrial-card px-4 py-3 flex items-center justify-between">
              <div>
                <p className="text-[10px] font-mono uppercase tracking-wider text-emerald-700">
                  Safe URLs
                </p>
                <p className="text-xl font-extrabold font-mono text-emerald-800 mt-0.5">
                  {stats.safe_count}
                </p>
              </div>
              <ShieldCheck className="h-4 w-4 text-emerald-600" />
            </div>
            <div className="industrial-card px-4 py-3 flex items-center justify-between">
              <div>
                <p className="text-[10px] font-mono uppercase tracking-wider text-amber-700">
                  Suspicious
                </p>
                <p className="text-xl font-extrabold font-mono text-amber-800 mt-0.5">
                  {stats.suspicious_count}
                </p>
              </div>
              <AlertTriangle className="h-4 w-4 text-amber-600" />
            </div>
            <div className="industrial-card px-4 py-3 flex items-center justify-between">
              <div>
                <p className="text-[10px] font-mono uppercase tracking-wider text-red-700">
                  Malicious
                </p>
                <p className="text-xl font-extrabold font-mono text-red-800 mt-0.5">
                  {stats.malicious_count}
                </p>
              </div>
              <Skull className="h-4 w-4 text-red-600" />
            </div>
          </section>
        )}

        {/* Report Card Dashboard */}
        {report && (
          <section className="space-y-6">
            <div className="industrial-card border-neutral-900 overflow-hidden">
              <div className="px-5 py-3 bg-neutral-950 text-white flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="text-[10px] font-mono uppercase tracking-widest text-neutral-400 shrink-0">
                    Scan Report
                  </span>
                  <span className="text-xs font-mono text-white truncate">
                    {report.normalized_url}
                  </span>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 text-[11px] font-mono font-bold uppercase tracking-wider border border-white/30 bg-white/10">
                    {report.cache_hit ? (
                      <Zap className="h-3 w-3 text-emerald-400" />
                    ) : (
                      <Radio className="h-3 w-3 text-neutral-300" />
                    )}
                    {Math.round(report.scan_time_ms)} ms •{" "}
                    {report.cache_hit ? "CACHED" : "LIVE SCAN"}
                  </span>
                </div>
              </div>

              <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
                <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-neutral-200 pb-4 lg:pb-0 lg:pr-6">
                  <SafetyGauge score={report.safety_score} verdict={report.verdict} />
                </div>
                <div className="lg:col-span-8 space-y-4">
                  <ReasonsPanel reasons={report.reasons} verdict={report.verdict} />
                  <div className="pt-3 border-t border-neutral-200 flex flex-wrap items-center gap-x-6 gap-y-1 text-[11px] font-mono text-neutral-500">
                    <span className="inline-flex items-center gap-1">
                      <Hash className="h-3 w-3" />
                      SHA-256: {report.url_hash.slice(0, 16)}...
                    </span>
                    <span>HOST: {report.hostname}</span>
                    <span>CACHE: {report.cache_backend.toUpperCase()}</span>
                  </div>
                </div>
              </div>
            </div>

            {/* 4-Card Breakdown Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              <WhoisCard whois={report.whois} />
              <SslCard ssl={report.ssl} />
              <RedirectCard redirects={report.redirects} />
              <MlCard ml={report.ml} />
            </div>

            <DnsSignalsCard dns={report.dns_heuristics} />
          </section>
        )}

        <HistoryTable
          items={history}
          onSelect={handleSelectHistory}
          activeScanId={report?.scan_id}
        />
      </main>

      <footer className="border-t border-neutral-300 bg-white mt-12">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-4 flex flex-col sm:flex-row items-center justify-between gap-2 text-[11px] font-mono text-neutral-500 uppercase tracking-wider">
          <span>PhishGuard • Smart Phishing &amp; Malicious URL Analyzer</span>
          <span>FastAPI • scikit-learn • React • TypeScript • SQLite</span>
        </div>
      </footer>
    </div>
  );
}
