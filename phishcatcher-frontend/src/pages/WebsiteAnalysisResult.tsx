import { ArrowLeft, Check, X, Minus, CircleAlert, ShieldAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import { useLocation, useNavigate } from "react-router-dom";
import type { AnalysisDetail, AnalysisSection, ScanResult } from "../lib/api";

const RED = "#FF3B5C";
const GREEN = "#39FF8C";
const AMBER = "#FFB020";
const UNKNOWN = "Unknown";

type Status = "flagged" | "ok" | "unknown";

interface DetailRow {
  label: string;
  value: string;
  status: Status;
}

function findDetail(section: AnalysisSection, label: string): AnalysisDetail | undefined {
  if (!section.available) return undefined;
  return section.details.find((d) => d.label === label);
}

function rowFrom(section: AnalysisSection, sourceLabel: string, displayLabel = sourceLabel): DetailRow {
  const detail = findDetail(section, sourceLabel);
  if (!detail || !detail.value || detail.value === "Unknown") {
    return { label: displayLabel, value: UNKNOWN, status: "unknown" };
  }
  return { label: displayLabel, value: detail.value, status: detail.flagged ? "flagged" : "ok" };
}

function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return UNKNOWN;
  }
}

function redirectRow(content: AnalysisSection): DetailRow {
  const followed = findDetail(content, "Redirects Followed");
  const metaRefresh = findDetail(content, "Meta Refresh Redirect");
  if (!followed && !metaRefresh) return { label: "Redirects", value: UNKNOWN, status: "unknown" };

  const parts: string[] = [];
  if (followed) parts.push(`${followed.value} followed`);
  if (metaRefresh?.value === "Yes") parts.push("meta-refresh");
  return {
    label: "Redirects",
    value: parts.join(", ") || UNKNOWN,
    status: followed?.flagged || metaRefresh?.flagged ? "flagged" : "ok",
  };
}

function buildGroups(result: ScanResult): { title: string; rows: DetailRow[] }[] {
  const { urlAnalysis: url, domainAnalysis: domain, contentAnalysis: content } = result;
  const domainDetail = findDetail(domain, "Domain");

  return [
    {
      title: "URL",
      rows: [
        { label: "Domain", value: domainDetail?.value || hostnameOf(result.url), status: "ok" },
        rowFrom(url, "HTTPS"),
        rowFrom(url, "IP Address as Host", "IP Address as Host"),
        rowFrom(url, "Suspicious Keywords"),
        rowFrom(url, "URL Shortener"),
        rowFrom(url, "Punycode / IDN"),
      ],
    },
    {
      title: "Domain",
      rows: [rowFrom(domain, "Domain Age"), rowFrom(domain, "DNS Resolution")],
    },
    {
      title: "Page Content",
      rows: [
        rowFrom(content, "Login Form Present", "Login Form"),
        rowFrom(content, "Form Submits Externally", "External Form Submission"),
        redirectRow(content),
      ],
    },
  ];
}

function StatusIcon({ status }: { status: Status }) {
  if (status === "flagged") return <X className="w-3.5 h-3.5 shrink-0" style={{ color: RED }} aria-label="Suspicious" />;
  if (status === "ok") return <Check className="w-3.5 h-3.5 shrink-0 text-slate-500" aria-label="OK" />;
  return <Minus className="w-3.5 h-3.5 shrink-0 text-slate-600" aria-label="Unknown" />;
}

function DetailGroup({ title, rows }: { title: string; rows: DetailRow[] }) {
  return (
    <div className="border border-[#2E3238] bg-[#0C0D10]">
      <p className="px-4 py-2.5 border-b border-[#2E3238] text-[11px] font-semibold text-slate-500 tracking-[0.2em] uppercase">
        {title}
      </p>
      <dl className="divide-y divide-[#1C1F24]">
        {rows.map((row) => (
          <div key={row.label} className="flex items-center justify-between gap-4 px-4 py-2.5 text-[13px]">
            <dt className="text-slate-400">{row.label}</dt>
            <dd
              className="flex items-center gap-1.5 font-medium text-right break-all"
              style={{ color: row.status === "flagged" ? RED : row.status === "unknown" ? "#64748B" : "#CBD5E1" }}
            >
              {row.value}
              <StatusIcon status={row.status} />
            </dd>
          </div>
        ))}
      </dl>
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

  const isPhishing = result.prediction === "phishing";
  const isUnverified = !isPhishing && result.domainExists === false;
  const accent = isPhishing ? RED : isUnverified ? AMBER : GREEN;
  const tint = isPhishing ? "255,59,92" : isUnverified ? "255,176,32" : "57,255,140";
  const VerdictIcon = isPhishing || isUnverified ? ShieldAlert : ShieldCheck;
  const verdictTitle = isPhishing ? "PHISHING WEBSITE" : isUnverified ? "UNVERIFIED WEBSITE" : "LEGITIMATE WEBSITE";
  const verdictSubtitle = isPhishing
    ? "Do not enter passwords, payment or personal details on this site."
    : isUnverified
      ? "This domain does not exist, so it cannot be confirmed as safe."
      : "No significant phishing indicators were found.";
  const groups = buildGroups(result);

  return (
    <div className="min-h-screen w-full bg-[#050506] flex items-center justify-center p-4 sm:p-8 font-mono">
      <div
        className="relative w-full max-w-3xl bg-[#0A0A0C] border border-[#2E3238]"
        style={{ clipPath: "polygon(36px 0, 100% 0, 100% 100%, 0 100%, 0 36px)" }}
      >
        <div className="px-5 sm:px-10 py-8 sm:py-10">
          <button
            onClick={() => navigate("/")}
            className="group inline-flex items-center gap-2 text-[13px] text-slate-400 hover:text-slate-100 transition-colors mb-8"
          >
            <ArrowLeft className="w-3.5 h-3.5 group-hover:-translate-x-0.5 transition-transform" />
            Back to Home
          </button>

          <p className="text-[12px] tracking-[0.35em] text-slate-500 uppercase mb-4 text-center">
            Website Analysis
          </p>

          <div
            role="status"
            className="flex flex-col sm:flex-row items-center justify-center gap-3 sm:gap-4 border px-5 py-6 mb-6 text-center"
            style={{
              borderColor: `rgba(${tint},0.5)`,
              backgroundColor: `rgba(${tint},0.07)`,
            }}
          >
            <VerdictIcon className="w-10 h-10 shrink-0" style={{ color: accent }} aria-hidden="true" />
            <div>
              <p className="text-[22px] sm:text-[26px] font-bold tracking-wider" style={{ color: accent }}>
                {verdictTitle}
              </p>
              <p className="text-[12px] text-slate-400 mt-1">{verdictSubtitle}</p>
            </div>
          </div>

          <div className="border border-[#2E3238] px-5 py-4 mb-6">
            <p className="text-[10px] tracking-[0.25em] text-slate-500 uppercase mb-1.5">Scanned URL</p>
            <p className="text-[14px] text-slate-100 break-all">{result.url}</p>
          </div>

          {result.recommendation && (
            <div
              className="flex items-start gap-2.5 px-4 py-3.5 mb-6 border"
              style={{
                borderColor: `rgba(${tint},0.3)`,
                backgroundColor: `rgba(${tint},0.05)`,
              }}
            >
              <CircleAlert className="w-4 h-4 mt-0.5 shrink-0" style={{ color: accent }} aria-hidden="true" />
              <p className="text-[13px] text-slate-300 leading-relaxed">{result.recommendation}</p>
            </div>
          )}

          {result.suspiciousFactors.length > 0 && (
            <div className="mb-8">
              <p className="text-[13px] font-semibold text-slate-200 tracking-wide mb-3">Suspicious Factors</p>
              <ul className="space-y-1.5">
                {result.suspiciousFactors.map((factor) => (
                  <li key={factor} className="text-[13px] text-slate-400 flex items-start gap-2">
                    <TriangleAlert className="w-3.5 h-3.5 mt-0.5 shrink-0" style={{ color: RED }} aria-hidden="true" />
                    {factor}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <p className="text-[13px] font-semibold text-slate-200 tracking-wide mb-4">Detection Details</p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-8">
            {groups.map((group) => (
              <div key={group.title} className={group.title === "URL" ? "md:row-span-2" : ""}>
                <DetailGroup title={group.title} rows={group.rows} />
              </div>
            ))}
          </div>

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
