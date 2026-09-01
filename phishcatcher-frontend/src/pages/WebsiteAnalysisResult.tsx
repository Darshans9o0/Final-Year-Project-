import { ArrowLeft, Check, X, Minus, Circle, CircleAlert } from "lucide-react";
import { useLocation, useNavigate } from "react-router-dom";
import type { AnalysisDetail, AnalysisSection, ScanResult } from "../lib/api";

/* ---------------------------------------------------------
   WebsiteAnalysisResult — terminal/readout aesthetic
   Palette: near-black #0A0A0C, hairline #2E3238,
   safe neon #39FF8C, threat neon #FF3B5C, amber glitch tick #FF3B5C/30
   Font: monospace throughout — the whole page reads like a
   printout from a scan tool, boxes drawn with real borders
   instead of literal ASCII characters.
   Signature: the notched terminal-window corner + the
   flickering tick-rail running down the right edge.

   Data comes from the real POST /api/scan response, passed via
   `navigate("/website-analysis-result", { state: { result } })` from
   ScannerPage — see src/lib/api.ts for the ScanResult shape.
--------------------------------------------------------- */

const RISK_LEVEL_LABEL: Record<ScanResult["riskLevel"], string> = {
  LOW: "LOW",
  MEDIUM: "MEDIUM",
  HIGH: "HIGH",
  CRITICAL: "CRITICAL",
};

/** Tick-rail down the right edge — mostly idle, a few flagged red. */
const TICK_PATTERN: boolean[] = [
  false, false, false, true, false, false, false, false, false, false,
  false, false, true, false, false, false, false, false, false, false,
  true, false, false, false, false, false, false, false, false, false,
  false, false, true, false,
];

function SectionDetails({ title, section }: { title: string; section: AnalysisSection }) {
  if (!section.available || section.details.length === 0) {
    return (
      <div className="mb-5">
        <p className="text-[11px] font-semibold text-slate-500 tracking-wide uppercase mb-2">{title}</p>
        <p className="text-[13px] text-slate-600 italic">Unavailable for this scan</p>
      </div>
    );
  }

  return (
    <div className="mb-5">
      <p className="text-[11px] font-semibold text-slate-500 tracking-wide uppercase mb-2">{title}</p>
      <div className="space-y-2.5">
        {section.details.map((d: AnalysisDetail) => (
          <div key={d.label} className="flex items-center justify-between text-[13px]">
            <span className="text-slate-400">{d.label}</span>
            <span className="font-medium" style={{ color: d.flagged ? "#FF3B5C" : "#CBD5E1" }}>
              {d.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function WebsiteAnalysisResult() {
  const navigate = useNavigate();
  const location = useLocation();
  const result = (location.state as { result?: ScanResult } | null)?.result;

  if (!result) {
    return (
      <div className="min-h-screen w-full bg-[#050506] flex items-center justify-center p-4 sm:p-8 font-mono">
        <div className="w-full max-w-md border border-[#2E3238] bg-[#0A0A0C] px-7 py-10 text-center">
          <p className="text-[14px] text-slate-300 mb-6">
            No scan data to show. Run a scan first.
          </p>
          <button
            onClick={() => navigate("/scanner")}
            className="border border-[#3A3F45] px-6 py-2.5 text-[13px] tracking-wide text-slate-200 hover:border-slate-400 hover:text-white transition-colors"
          >
            Go to Scanner
          </button>
        </div>
      </div>
    );
  }

  const isSafe = result.prediction === "legitimate";
  const accent = isSafe ? "#39FF8C" : "#FF3B5C";
  const accentDim = isSafe ? "rgba(57,255,140,0.12)" : "rgba(255,59,92,0.12)";

  const categories: { label: string; section: AnalysisSection }[] = [
    { label: "URL Analysis", section: result.urlAnalysis },
    { label: "Domain", section: result.domainAnalysis },
    { label: "Content", section: result.contentAnalysis },
  ];

  return (
    <div className="min-h-screen w-full bg-[#050506] flex items-center justify-center p-4 sm:p-8 font-mono">
      <style>{`
        @keyframes flicker {
          0%, 96%, 100% { opacity: 1; }
          97% { opacity: 0.25; }
        }
        @keyframes dotPulse {
          0%, 100% { box-shadow: 0 0 0 0 currentColor; opacity: 1; }
          50% { box-shadow: 0 0 0 6px transparent; opacity: 0.7; }
        }
        .tick-flagged { animation: flicker 3.2s ease-in-out infinite; }
        .verdict-dot { animation: dotPulse 1.8s ease-in-out infinite; }
        @media (prefers-reduced-motion: reduce) {
          .tick-flagged, .verdict-dot { animation: none !important; }
        }
      `}</style>

      <div
        className="relative w-full max-w-2xl bg-[#0A0A0C] border border-[#2E3238]"
        style={{ clipPath: "polygon(36px 0, 100% 0, 100% 100%, 0 100%, 0 36px)" }}
      >
        {/* right tick-rail */}
        <div className="hidden sm:flex absolute -right-5 top-10 bottom-10 w-4 flex-col justify-between">
          {TICK_PATTERN.map((flagged, i) => (
            <span
              key={i}
              className={`h-3 w-px mx-auto ${flagged ? "tick-flagged" : ""}`}
              style={{ backgroundColor: flagged ? "#FF3B5C" : "#3A3F45" }}
            />
          ))}
        </div>

        <div className="px-7 sm:px-10 py-8 sm:py-10">
          {/* back link */}
          <button
            onClick={() => navigate("/")}
            className="group inline-flex items-center gap-2 text-[13px] text-slate-400 hover:text-slate-100 transition-colors mb-10"
          >
            <ArrowLeft className="w-3.5 h-3.5 group-hover:-translate-x-0.5 transition-transform" />
            Back TO Home
          </button>

          {/* heading */}
          <div className="text-center mb-8">
            <p className="text-[12px] tracking-[0.35em] text-slate-500 uppercase mb-6">
              Website Analysis
            </p>

            <div className="flex items-center justify-center gap-3 mb-5">
              <Circle
                className="verdict-dot w-3 h-3 shrink-0"
                style={{ color: accent, fill: accent }}
              />
              <span
                className="text-[17px] sm:text-[19px] font-semibold tracking-wide"
                style={{ color: accent }}
              >
                {isSafe ? "LEGITIMATE WEBSITE" : "PHISHING DETECTED"}
              </span>
            </div>

            <div className="flex items-center justify-center gap-8 text-[13px] text-slate-300">
              <span>
                Confidence:{" "}
                <span className="font-semibold" style={{ color: accent }}>
                  {result.confidence.toFixed(1)}%
                </span>
              </span>
              <span>
                Risk Level:{" "}
                <span className="font-semibold" style={{ color: accent }}>
                  {RISK_LEVEL_LABEL[result.riskLevel]}
                </span>
              </span>
            </div>
          </div>

          {/* url box */}
          <div className="border border-[#2E3238] px-5 py-4 mb-6">
            <p className="text-[10px] tracking-[0.25em] text-slate-500 uppercase mb-1.5">URL</p>
            <p className="text-[14px] text-slate-100 break-all">{result.url}</p>
          </div>

          {/* category boxes */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-9">
            {categories.map((cat) => {
              const available = cat.section.available;
              const safe = cat.section.safe;
              const color = !available ? "#8B95A1" : safe ? "#39FF8C" : "#FF3B5C";
              return (
                <div
                  key={cat.label}
                  className="border px-4 py-3.5 flex items-center justify-between"
                  style={{
                    borderColor: !available
                      ? "rgba(139,149,161,0.3)"
                      : safe
                        ? "rgba(57,255,140,0.35)"
                        : "rgba(255,59,92,0.4)",
                    backgroundColor: !available
                      ? "rgba(139,149,161,0.05)"
                      : safe
                        ? accentDim.replace("0.12", "0.05")
                        : "rgba(255,59,92,0.05)",
                  }}
                >
                  <span className="text-[13px] text-slate-300">{cat.label}</span>
                  <span className="inline-flex items-center gap-1 text-[12px] font-semibold" style={{ color }}>
                    {!available ? (
                      <Minus className="w-3.5 h-3.5" />
                    ) : safe ? (
                      <Check className="w-3.5 h-3.5" />
                    ) : (
                      <X className="w-3.5 h-3.5" />
                    )}
                    {!available ? "N/A" : safe ? "Safe" : "Unsafe"}
                  </span>
                </div>
              );
            })}
          </div>

          {/* recommendation */}
          <div
            className="flex items-start gap-2.5 px-4 py-3.5 mb-9 border"
            style={{
              borderColor: isSafe ? "rgba(57,255,140,0.25)" : "rgba(255,59,92,0.3)",
              backgroundColor: isSafe ? "rgba(57,255,140,0.04)" : "rgba(255,59,92,0.06)",
            }}
          >
            <CircleAlert className="w-4 h-4 mt-0.5 shrink-0" style={{ color: accent }} />
            <p className="text-[13px] text-slate-300 leading-relaxed">{result.recommendation}</p>
          </div>

          {/* suspicious factors */}
          {result.suspiciousFactors.length > 0 && (
            <div className="mb-9">
              <p className="text-[13px] font-semibold text-slate-200 tracking-wide mb-3">
                Suspicious Factors
              </p>
              <ul className="space-y-1.5">
                {result.suspiciousFactors.map((factor) => (
                  <li key={factor} className="text-[13px] text-slate-400 flex items-start gap-2">
                    <span className="text-[#FF3B5C] mt-0.5">•</span>
                    {factor}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* detection details */}
          <p className="text-[13px] font-semibold text-slate-200 tracking-wide mb-4">
            Detection Details
          </p>
          <div className="mb-2">
            <SectionDetails title="URL Analysis" section={result.urlAnalysis} />
            <SectionDetails title="Domain Analysis" section={result.domainAnalysis} />
            <SectionDetails title="Content Analysis" section={result.contentAnalysis} />
          </div>

          {/* action */}
          <div className="flex justify-center">
            <button
              onClick={() => navigate("/scanner")}
              className="border border-[#3A3F45] px-6 py-2.5 text-[13px] tracking-wide text-slate-200 hover:border-slate-400 hover:text-white transition-colors"
            >
              Scan Another URL
            </button>
          </div>

          {result.mlModel.isFallback && (
            <p className="mt-6 text-center text-[11px] text-slate-600">
              ML model was unreachable — this scan used heuristic-only scoring.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
