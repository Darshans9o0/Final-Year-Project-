import React, { useState, useRef, useEffect } from "react";
import {
  ScanLine,
  Lock,
  Globe2,
  Fingerprint,
  History,
  ArrowLeft,
  Search,
  CircleAlert,
} from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { scanUrl } from "../lib/api";
import { ApiError, useAuth } from "../context/AuthContext";

/* ---------------------------------------------------------
   PhishNet.AI — URL threat checker
   Palette: void navy #0A0E16, panel #10151F, hairline #1E2733
   accent cyan #33C7E0 (trust), accent red #FF5470 (threat)
   Signature: live radar sweep on the URL field + a verdict
   dial that "resolves" out of scanline noise.
--------------------------------------------------------- */

type Stage = "idle" | "scanning";

const SCAN_STEPS: string[] = [
  "Validating and resolving the URL…",
  "Running URL & domain analysis…",
  "Fetching page content…",
  "Scoring with the Random Forest model…",
  "Weighing final verdict…",
];

export default function PhishNetApp() {
  const [url, setUrl] = useState<string>("");
  const [stage, setStage] = useState<Stage>("idle");
  const [stepIndex, setStepIndex] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const navigate = useNavigate();
  const { isAuthenticated, token, logout } = useAuth();

  useEffect(() => {
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
      abortRef.current?.abort();
    };
  }, []);

  async function handleAnalyze(): Promise<void> {
    const trimmed = url.trim();
    if (!trimmed || stage === "scanning") return;

    setError(null);
    setStage("scanning");
    setStepIndex(0);

    // Real scan duration varies (content fetch/WHOIS/ML can each take a
    // moment) — cycle the readout steps for as long as the request runs
    // rather than assuming a fixed duration.
    let i = 0;
    timerRef.current = setInterval(() => {
      i = (i + 1) % SCAN_STEPS.length;
      setStepIndex(i);
    }, 480);

    const controller = new AbortController();
    abortRef.current = controller;

    try {
      // Passing the token (when logged in) makes the backend save this
      // scan to the user's history; omitted entirely for an anonymous
      // scan, which behaves exactly as before.
      const result = await scanUrl(trimmed, token, controller.signal);
      if (timerRef.current) clearInterval(timerRef.current);
      navigate("/website-analysis-result", { state: { result } });
    } catch (err) {
      if (timerRef.current) clearInterval(timerRef.current);
      setStage("idle");
      setError(err instanceof ApiError ? err.message : "Something went wrong. Please try again.");
    }
  }

  return (
    <div className="min-h-screen w-full bg-[#0A0E16] text-slate-200 font-sans relative overflow-hidden">
      <style>{`
        @keyframes scanline {
          0% { transform: translateX(-100%); }
          100% { transform: translateX(100%); }
        }
        @keyframes pulseGlow {
          0%, 100% { opacity: .35; }
          50% { opacity: .8; }
        }
        @keyframes drift {
          0% { background-position: 0 0; }
          100% { background-position: 120px 120px; }
        }
        @keyframes fadeUp {
          from { opacity: 0; transform: translateY(10px); }
          to { opacity: 1; transform: translateY(0); }
        }
        .fade-up { animation: fadeUp .5s ease forwards; }
        .grid-drift {
          background-image:
            linear-gradient(rgba(51,199,224,0.06) 1px, transparent 1px),
            linear-gradient(90deg, rgba(51,199,224,0.06) 1px, transparent 1px);
          background-size: 40px 40px;
          animation: drift 16s linear infinite;
        }
        .mono { font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace; }
        @media (prefers-reduced-motion: reduce) {
          .grid-drift, .scan-sweep, .fade-up { animation: none !important; }
        }
      `}</style>

      {/* ambient grid + glow */}
      <div className="absolute inset-0 grid-drift pointer-events-none" />
      <div
        className="absolute -top-40 left-1/2 -translate-x-1/2 w-[720px] h-[420px] rounded-full pointer-events-none"
        style={{
          background: "radial-gradient(closest-side, rgba(51,199,224,0.14), transparent 70%)",
        }}
      />

      {/* header */}
      <header className="relative z-10 flex items-center gap-2.5 px-6 sm:px-10 h-16 border-b border-[#1E2733]/80 backdrop-blur-sm">
        <div className="w-7 h-7 rounded-md bg-[#33C7E0]/10 border border-[#33C7E0]/30 flex items-center justify-center">
          <ScanLine className="w-4 h-4 text-[#33C7E0]" strokeWidth={2.25} />
        </div>
        <span className="font-semibold tracking-tight text-[15px] text-slate-100">
          PhishNet<span className="text-[#33C7E0]">.AI</span>
        </span>
        <span className="ml-3 hidden sm:flex items-center gap-1.5 text-[11px] text-slate-500 mono">
          <span className="relative flex h-1.5 w-1.5">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#33C7E0] opacity-60" />
            <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-[#33C7E0]" />
          </span>
          threat feed live
        </span>

        <div className="ml-auto flex items-center gap-4 mono text-[11px]">
          {isAuthenticated ? (
            <>
              <Link to="/history" className="text-slate-400 hover:text-[#33C7E0] transition-colors">
                History
              </Link>
              <button onClick={logout} className="text-slate-400 hover:text-[#FF5470] transition-colors">
                Log out
              </button>
            </>
          ) : (
            <Link to="/login" className="text-slate-400 hover:text-[#33C7E0] transition-colors">
              Log in
            </Link>
          )}
        </div>
      </header>

      {/* main */}
      <main className="relative z-10 max-w-3xl mx-auto px-6 sm:px-10 pt-20 pb-24">
        <div className="mb-2 flex items-center gap-2 text-[11px] mono tracking-[0.2em] text-slate-500 uppercase">
          <ScanLine className="w-3.5 h-3.5 text-[#33C7E0]" />
          URL threat inspector
        </div>

        <h1 className="text-[44px] sm:text-[56px] leading-[1.02] font-semibold tracking-tight text-slate-50 mb-4">
          Check a <span className="text-[#33C7E0]">URL</span>
        </h1>

        <p className="text-slate-400 text-[15px] leading-relaxed max-w-md mb-8">
          Paste a link below. We inspect its certificate, structure and
          lexical fingerprint to tell you whether it's{" "}
          <span className="text-[#33C7E0] font-medium">legitimate</span> or{" "}
          <span className="text-[#FF5470] font-medium">phishing</span>.
        </p>

        {/* input card */}
        <div className="relative rounded-2xl border border-[#1E2733] bg-[#10151F]/80 p-5 sm:p-6 shadow-[0_0_0_1px_rgba(255,255,255,0.02)]">
          <div
            className={`relative rounded-xl border overflow-hidden transition-colors duration-300 ${
              stage === "scanning" ? "border-[#33C7E0]/50" : "border-[#26313F] focus-within:border-[#33C7E0]/60"
            }`}
          >
            {stage === "scanning" && (
              <div
                className="scan-sweep absolute inset-y-0 w-1/3 pointer-events-none"
                style={{
                  background:
                    "linear-gradient(90deg, transparent, rgba(51,199,224,0.18), transparent)",
                  animation: "scanline 1.4s linear infinite",
                }}
              />
            )}
            <div className="flex items-center gap-2.5 px-4 py-3.5 bg-[#0D1219]">
              <Globe2 className="w-4 h-4 text-slate-500 shrink-0" />
              <input
                type="text"
                value={url}
                onChange={(e: React.ChangeEvent<HTMLInputElement>) => setUrl(e.target.value)}
                onKeyDown={(e: React.KeyboardEvent<HTMLInputElement>) => e.key === "Enter" && handleAnalyze()}
                placeholder="https://www.youtube.com/"
                className="mono w-full bg-transparent outline-none text-[14px] text-slate-100 placeholder:text-slate-600"
              />
            </div>
          </div>

          <div className="flex items-center gap-3 mt-4">
            <button
              onClick={handleAnalyze}
              disabled={!url.trim() || stage === "scanning"}
              className="group relative inline-flex items-center gap-2 rounded-lg bg-[#33C7E0] text-[#06222A] text-[13px] font-semibold px-4 py-2.5 tracking-wide uppercase disabled:opacity-40 disabled:cursor-not-allowed hover:bg-[#5AD3E6] active:scale-[0.98] transition-all"
            >
              <Search className="w-3.5 h-3.5" strokeWidth={2.5} />
              {stage === "scanning" ? "Analyzing…" : "Analyze URL"}
            </button>
            <button
              onClick={() => navigate("/")}
              className="inline-flex items-center gap-2 rounded-lg border border-[#26313F] text-slate-400 text-[13px] font-medium px-4 py-2.5 hover:text-slate-200 hover:border-[#3A4756] transition-colors"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              Return home
            </button>
          </div>

          {/* scanning readout */}
          {stage === "scanning" && (
            <div className="mt-5 pt-4 border-t border-[#1E2733] fade-up">
              <div className="flex items-center gap-2 mono text-[12px] text-[#33C7E0]">
                <span className="w-1.5 h-1.5 rounded-full bg-[#33C7E0]" style={{ animation: "pulseGlow 1s ease-in-out infinite" }} />
                {SCAN_STEPS[stepIndex]}
              </div>
              <div className="mt-3 h-1 w-full bg-[#1E2733] rounded-full overflow-hidden">
                <div
                  className="h-full bg-[#33C7E0] rounded-full transition-all duration-500 ease-out"
                  style={{ width: `${((stepIndex + 1) / SCAN_STEPS.length) * 100}%` }}
                />
              </div>
            </div>
          )}

          {/* error */}
          {error && (
            <div className="mt-5 pt-4 border-t border-[#1E2733] fade-up">
              <div className="flex items-start gap-2 rounded-lg bg-[#FF5470]/8 border border-[#FF5470]/20 px-3 py-2.5 text-[12.5px] text-[#FF9DAE]">
                <CircleAlert className="w-4 h-4 mt-0.5 shrink-0" />
                {error}
              </div>
            </div>
          )}
        </div>

        {/* footer trust strip */}
        <div className="mt-14 flex flex-wrap items-center gap-x-8 gap-y-3 text-[11.5px] text-slate-600 mono">
          <span className="flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5" /> TLS inspection
          </span>
          <span className="flex items-center gap-1.5">
            <Fingerprint className="w-3.5 h-3.5" /> Lexical fingerprinting
          </span>
          <span className="flex items-center gap-1.5">
            <History className="w-3.5 h-3.5" /> Blacklist cross-reference
          </span>
        </div>
      </main>
    </div>
  );
}
