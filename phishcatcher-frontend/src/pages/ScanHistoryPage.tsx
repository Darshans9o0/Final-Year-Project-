import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ArrowLeft, LogOut, ShieldAlert, ShieldCheck } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { ApiError, fetchScanHistory, type RiskLevel, type ScanHistoryItem } from "../lib/api";

/* ---------------------------------------------------------
   ScanHistoryPage — same terminal/readout aesthetic as
   WebsiteAnalysisResult (near-black ground, hairline borders,
   safe/threat neon accents), listing this user's past scans
   via the authenticated GET /api/scan/history endpoint.
--------------------------------------------------------- */

const RISK_LEVEL_COLOR: Record<RiskLevel, string> = {
  LOW: "#39FF8C",
  MEDIUM: "#FFD166",
  HIGH: "#FF8A3D",
  CRITICAL: "#FF3B5C",
};

const PAGE_SIZE = 10;

export default function ScanHistoryPage() {
  const { user, token, logout } = useAuth();
  const navigate = useNavigate();

  const [scans, setScans] = useState<ScanHistoryItem[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(
    async (targetPage: number) => {
      if (!token) return;
      setLoading(true);
      setError(null);
      try {
        const result = await fetchScanHistory(token, { page: targetPage, limit: PAGE_SIZE });
        setScans(result.scans);
        setPage(result.pagination.page);
        setTotalPages(result.pagination.totalPages);
        setTotal(result.pagination.total);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : "Could not load scan history.");
      } finally {
        setLoading(false);
      }
    },
    [token]
  );

  useEffect(() => {
    load(1);
  }, [load]);

  function handleLogout() {
    logout();
    navigate("/");
  }

  return (
    <div className="min-h-screen w-full bg-[#050506] px-4 py-10 font-mono text-slate-200 sm:px-8">
      <div className="mx-auto max-w-3xl">
        <div className="mb-8 flex items-center justify-between">
          <button
            onClick={() => navigate("/scanner")}
            className="group inline-flex items-center gap-2 text-[13px] text-slate-400 transition-colors hover:text-slate-100"
          >
            <ArrowLeft className="h-3.5 w-3.5 transition-transform group-hover:-translate-x-0.5" />
            Back to Scanner
          </button>
          <button
            onClick={handleLogout}
            className="inline-flex items-center gap-2 text-[13px] text-slate-400 transition-colors hover:text-[#FF3B5C]"
          >
            <LogOut className="h-3.5 w-3.5" />
            Log out
          </button>
        </div>

        <p className="mb-2 text-[12px] uppercase tracking-[0.35em] text-slate-500">Scan History</p>
        <h1 className="mb-1 truncate text-[22px] font-semibold text-slate-50">{user?.email}</h1>
        <p className="mb-8 text-[13px] text-slate-500">
          {total > 0 ? `${total} scan${total === 1 ? "" : "s"} on record.` : "Your past scans, most recent first."}
        </p>

        {loading && <p className="text-[13px] text-slate-500">Loading…</p>}

        {!loading && error && (
          <div className="mb-6 border border-[#FF3B5C]/30 bg-[#FF3B5C]/5 px-4 py-3 text-[13px] text-[#FF9DAE]">
            {error}
          </div>
        )}

        {!loading && !error && scans.length === 0 && (
          <div className="border border-[#2E3238] px-5 py-10 text-center text-[13px] text-slate-500">
            No scans yet.{" "}
            <button onClick={() => navigate("/scanner")} className="text-[#33C7E0] hover:underline">
              Run your first scan
            </button>
          </div>
        )}

        {!loading && !error && scans.length > 0 && (
          <div className="space-y-3">
            {scans.map((scan) => {
              const isSafe = scan.prediction === "legitimate";
              const accent = isSafe ? "#39FF8C" : "#FF3B5C";
              return (
                <div key={scan.id} className="border border-[#2E3238] bg-[#0A0A0C] px-5 py-4">
                  <div className="mb-2 flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-2">
                      {isSafe ? (
                        <ShieldCheck className="h-4 w-4 shrink-0" style={{ color: accent }} />
                      ) : (
                        <ShieldAlert className="h-4 w-4 shrink-0" style={{ color: accent }} />
                      )}
                      <span className="truncate text-[13px] text-slate-200">{scan.url}</span>
                    </div>
                    <span
                      className="shrink-0 text-[11px] font-semibold tracking-wide"
                      style={{ color: RISK_LEVEL_COLOR[scan.riskLevel] }}
                    >
                      {scan.riskLevel}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-[11.5px] text-slate-500">
                    <span>
                      Prediction: <span style={{ color: accent }}>{scan.prediction}</span>
                    </span>
                    <span>Confidence: {scan.confidence.toFixed(1)}%</span>
                    <span>Risk Score: {scan.riskScore}/100</span>
                    <span>{new Date(scan.scannedAt).toLocaleString()}</span>
                    {scan.isFallback && <span className="text-amber-500">heuristic-only</span>}
                  </div>

                  {scan.suspiciousFactors.length > 0 && (
                    <ul className="mt-2.5 space-y-1">
                      {scan.suspiciousFactors.slice(0, 3).map((factor) => (
                        <li key={factor} className="flex items-start gap-1.5 text-[11.5px] text-slate-500">
                          <span className="mt-0.5 text-[#FF3B5C]">•</span>
                          {factor}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {!loading && !error && totalPages > 1 && (
          <div className="mt-8 flex items-center justify-center gap-4 text-[12px] text-slate-400">
            <button
              disabled={page <= 1}
              onClick={() => load(page - 1)}
              className="transition-colors hover:text-white disabled:opacity-30"
            >
              Previous
            </button>
            <span>
              Page {page} of {totalPages}
            </span>
            <button
              disabled={page >= totalPages}
              onClick={() => load(page + 1)}
              className="transition-colors hover:text-white disabled:opacity-30"
            >
              Next
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
