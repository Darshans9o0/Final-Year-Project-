const RISK_LEVELS = [
  { level: "LOW", max: 25 },
  { level: "MEDIUM", max: 50 },
  { level: "HIGH", max: 75 },
  { level: "CRITICAL", max: 100 },
];

const ML_WEIGHT = 0.5;
const HEURISTIC_WEIGHT = 0.5;
const PHISHING_THRESHOLD = 45;

function levelForScore(score) {
  const found = RISK_LEVELS.find((entry) => score <= entry.max);
  return (found || RISK_LEVELS[RISK_LEVELS.length - 1]).level;
}

function recommendationFor(level, prediction) {
  switch (level) {
    case "CRITICAL":
      return "Do not visit this site or enter any information. This URL shows strong indicators of phishing — block it and report it to your IT/security team.";
    case "HIGH":
      return "Treat this URL as unsafe. Avoid entering credentials, payment details, or personal data, and verify the sender/source through another channel before proceeding.";
    case "MEDIUM":
      return "Proceed with caution. Some suspicious signals were found — double-check the domain spelling and avoid submitting sensitive information unless you can confirm the site is legitimate.";
    default:
      return prediction === "phishing"
        ? "No strong risk signals were found, but the model flagged this URL. Consider verifying the domain before entering sensitive information."
        : "No significant risk indicators were detected. This URL appears safe, but always stay alert for unexpected login or payment requests.";
  }
}

// A domain with no DNS record is treated as phishing: links to it are typically
// fake, typo-squatted, or point at a phishing site that was already taken down.
const UNRESOLVED_DOMAIN_MIN_SCORE = 55;
const UNRESOLVED_RECOMMENDATION =
  "No website exists at this address — the domain has no working DNS record. Links to non-existent domains are typically fake, typo-squatted, or point to a phishing site that was already taken down — do not trust or share this link.";

function calculateRisk({ mlResult, urlAnalysis, domainAnalysis, contentAnalysis, domainExists }) {
  const heuristicComponents = [urlAnalysis, domainAnalysis, contentAnalysis]
    .filter((section) => section && section.available !== false)
    .map((section) => section.score)
    .filter((v) => typeof v === "number" && !Number.isNaN(v));
  const heuristicAverage =
    heuristicComponents.length > 0
      ? heuristicComponents.reduce((sum, v) => sum + v, 0) / heuristicComponents.length
      : 0;
  const heuristicMax = heuristicComponents.length > 0 ? Math.max(...heuristicComponents) : 0;
  const heuristicScore = 0.6 * heuristicMax + 0.4 * heuristicAverage;

  const mlScore = Math.round((mlResult?.probability ?? 0) * 100);

  const domainAge = domainAnalysis?.features?.domainAgeDays;
  const isEstablishedDomain =
    typeof domainAge === "number" && domainAge >= 365 && urlAnalysis?.features?.isHttps && heuristicMax < 25;
  const mlWeight = isEstablishedDomain ? 0.3 : ML_WEIGHT;
  const heuristicWeight = isEstablishedDomain ? 0.7 : HEURISTIC_WEIGHT;

  const blended = mlResult?.isFallback
    ? heuristicScore
    : mlWeight * mlScore + heuristicWeight * heuristicScore;

  let riskScore = Math.max(0, Math.min(100, Math.round(blended)));
  if (urlAnalysis?.features?.isOfficialBrandDomain && heuristicMax < 40) {
    riskScore = Math.min(riskScore, 20);
  }

  // Brand-spoofing signals are decisive on their own: a URL-only ML model can
  // score a clean-looking lookalike (roblox.com.bo, 0ff1ce365.com) as low risk.
  const f = urlAnalysis?.features || {};
  if (f.lookalikeBrand || f.leetBrand) {
    riskScore = Math.max(riskScore, 65);
  } else if (f.brandDomainInPath || f.impersonationWithLure) {
    riskScore = Math.max(riskScore, 55);
  }
  if (f.lureDomain || f.threatDomain) {
    riskScore = Math.max(riskScore, 60);
  }
  if (domainExists === false) {
    riskScore = Math.max(riskScore, UNRESOLVED_DOMAIN_MIN_SCORE);
  }
  const riskLevel = levelForScore(riskScore);
  const prediction = riskScore >= PHISHING_THRESHOLD ? "phishing" : "legitimate";
  const recommendation =
    domainExists === false && riskLevel !== "CRITICAL"
      ? UNRESOLVED_RECOMMENDATION
      : recommendationFor(riskLevel, prediction);

  return {
    riskScore,
    riskLevel,
    prediction,
    recommendation,
  };
}

module.exports = { calculateRisk, RISK_LEVELS };
