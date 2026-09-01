/**
 * Turns the ML prediction + heuristic analysis results into a single
 * user-facing risk score (0-100), risk level, and recommendation.
 *
 * Weighting: the ML model is the primary signal (it's the whole point of
 * the pipeline); the rule-based heuristic score acts as a corroborating/
 * dampening signal and is what carries the score when the ML service is
 * unreachable and mlResult.isFallback is true.
 */

const RISK_LEVELS = [
  { level: "LOW", max: 25 },
  { level: "MEDIUM", max: 50 },
  { level: "HIGH", max: 75 },
  { level: "CRITICAL", max: 100 },
];

const ML_WEIGHT = 0.7;
const HEURISTIC_WEIGHT = 0.3;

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

/**
 * @param {{ probability: number, isFallback?: boolean }} mlResult - probability in [0,1] that the URL is phishing.
 * @param {{ score: number }} urlAnalysis - heuristic score in [0,100].
 * @param {{ score: number }} domainAnalysis - heuristic score in [0,100].
 * @param {{ score: number }} contentAnalysis - heuristic score in [0,100].
 */
function calculateRisk({ mlResult, urlAnalysis, domainAnalysis, contentAnalysis }) {
  const heuristicComponents = [urlAnalysis?.score, domainAnalysis?.score, contentAnalysis?.score].filter(
    (v) => typeof v === "number" && !Number.isNaN(v)
  );
  const heuristicScore =
    heuristicComponents.length > 0
      ? heuristicComponents.reduce((sum, v) => sum + v, 0) / heuristicComponents.length
      : 0;

  const mlScore = Math.round((mlResult?.probability ?? 0) * 100);

  const blended = mlResult?.isFallback
    ? heuristicScore
    : ML_WEIGHT * mlScore + HEURISTIC_WEIGHT * heuristicScore;

  const riskScore = Math.max(0, Math.min(100, Math.round(blended)));
  const riskLevel = levelForScore(riskScore);
  const prediction = riskScore >= 50 ? "phishing" : "legitimate";

  return {
    riskScore,
    riskLevel,
    prediction,
    recommendation: recommendationFor(riskLevel, prediction),
  };
}

module.exports = { calculateRisk, RISK_LEVELS };
