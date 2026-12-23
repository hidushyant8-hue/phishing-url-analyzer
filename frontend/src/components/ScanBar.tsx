import { useState, type FormEvent } from "react";
import { Search, Loader2, AlertCircle, ShieldCheck, AlertTriangle, Skull } from "lucide-react";

interface ScanBarProps {
  onScan: (url: string) => void;
  isLoading: boolean;
  error: string | null;
}

const SAMPLE_URLS = [
  {
    label: "Safe Sample",
    url: "https://github.com/fastapi/fastapi",
    icon: ShieldCheck,
    tone: "hover:border-emerald-700 hover:bg-emerald-50 text-emerald-900",
  },
  {
    label: "Suspicious Sample",
    url: "http://bit.ly/3x9AbCd",
    icon: AlertTriangle,
    tone: "hover:border-amber-600 hover:bg-amber-50 text-amber-900",
  },
  {
    label: "Typosquatted Sample",
    url: "http://paypa1-secure-verify.xyz/login?session=a82f91d",
    icon: Skull,
    tone: "hover:border-red-700 hover:bg-red-50 text-red-900",
  },
];

const PARALLEL_CHECKS = [
  "WHOIS / Domain Age",
  "SSL/TLS Certificate",
  "Redirect Chain",
  "DNS & Heuristics",
  "AI/ML Classifier",
];

export function ScanBar({ onScan, isLoading, error }: ScanBarProps) {
  const [url, setUrl] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);

  const validateAndSubmit = (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) {
      setLocalError("Please enter a URL to scan.");
      return;
    }
    if (trimmed.length < 4 || !trimmed.includes(".")) {
      setLocalError("Enter a valid domain or URL (e.g., https://example.com).");
      return;
    }
    setLocalError(null);
    onScan(trimmed);
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    validateAndSubmit(url);
  };

  const handleSample = (sampleUrl: string) => {
    setUrl(sampleUrl);
    setLocalError(null);
    onScan(sampleUrl);
  };

  const displayError = localError || error;

  return (
    <section className="industrial-card border-neutral-900 p-6 sm:p-8">
      <div className="mb-5 flex flex-col sm:flex-row sm:items-end justify-between gap-2">
        <div>
          <p className="text-[11px] font-mono uppercase tracking-widest text-neutral-500">
            Target Inspection Engine
          </p>
          <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-neutral-950 mt-1">
            Analyze any URL in real time
          </h1>
        </div>
        <p className="text-xs font-mono text-neutral-500">
          ASYNC 5-PILLAR PIPELINE • SSRF PROTECTED
        </p>
      </div>

      <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-0">
        <div className="relative flex-1">
          <Search className="h-4 w-4 text-neutral-400 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (localError) setLocalError(null);
            }}
            placeholder="Paste URL to inspect (e.g., https://github.com or http://paypa1-login.xyz)"
            className="w-full h-12 sm:h-14 pl-11 pr-4 font-mono text-sm bg-neutral-50 border border-neutral-900 focus:bg-white focus:outline-none focus:ring-2 focus:ring-neutral-950 focus:ring-inset placeholder:text-neutral-400"
            disabled={isLoading}
            aria-label="Target URL"
          />
        </div>
        <button
          type="submit"
          disabled={isLoading}
          className="h-12 sm:h-14 px-8 bg-neutral-950 text-white font-mono text-xs sm:text-sm font-semibold uppercase tracking-widest border border-neutral-950 hover:bg-neutral-800 disabled:bg-neutral-400 disabled:border-neutral-400 transition-colors flex items-center justify-center gap-2 shrink-0"
        >
          {isLoading ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" />
              Scanning...
            </>
          ) : (
            "Scan URL"
          )}
        </button>
      </form>

      {displayError && (
        <div className="mt-3 flex items-center gap-2 px-3 py-2 bg-red-50 border border-red-300 text-red-900 text-xs font-mono">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{displayError}</span>
        </div>
      )}

      {isLoading && (
        <div className="mt-4 pt-4 border-t border-neutral-200">
          <p className="text-[11px] font-mono uppercase tracking-wider text-neutral-500 mb-2">
            Executing parallel checks via asyncio.gather...
          </p>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
            {PARALLEL_CHECKS.map((check) => (
              <div
                key={check}
                className="flex items-center gap-2 px-2.5 py-2 bg-neutral-50 border border-neutral-300 text-[11px] font-mono text-neutral-800"
              >
                <Loader2 className="h-3 w-3 animate-spin text-neutral-900 shrink-0" />
                <span className="truncate">{check}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="mt-5 pt-4 border-t border-neutral-200 flex flex-wrap items-center gap-2">
        <span className="text-[11px] font-mono uppercase tracking-wider text-neutral-500 mr-1">
          Quick Samples:
        </span>
        {SAMPLE_URLS.map((sample) => {
          const Icon = sample.icon;
          return (
            <button
              key={sample.label}
              type="button"
              onClick={() => handleSample(sample.url)}
              disabled={isLoading}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono border border-neutral-300 bg-white transition-colors disabled:opacity-50 ${sample.tone}`}
            >
              <Icon className="h-3.5 w-3.5" />
              <span>{sample.label}</span>
            </button>
          );
        })}
      </div>
    </section>
  );
}
