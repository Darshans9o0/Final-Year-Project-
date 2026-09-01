const { validateAndNormalizeUrl } = require("../utils/validateUrl");
const { runAnalysis } = require("./analysisService");
const mlService = require("./mlService");
const { calculateRisk } = require("../utils/riskEngine");
const logger = require("../utils/logger");

/**
 * End-to-end scan pipeline for POST /api/scan. Produces the finalized
 * response object handed straight back to the frontend.
 *
 * Primary flow:
 *   validate/normalize URL -> URL/domain/content analysis
 *   -> Python ML service (Random Forest) -> risk score/level -> response
 */
async function scanUrl(rawUrl) {
  const started = Date.now();
  const { normalizedUrl, urlObject, hostname } = validateAndNormalizeUrl(rawUrl);

  const analysis = await runAnalysis({ urlObject, hostname });

  const heuristicAverage = average([
    analysis.urlAnalysis.score,
    analysis.domainAnalysis.score,
    analysis.contentAnalysis.score,
  ]);

  const mlResult = await mlService.getPrediction(normalizedUrl, analysis.features, heuristicAverage);

  const risk = calculateRisk({
    mlResult,
    urlAnalysis: analysis.urlAnalysis,
    domainAnalysis: analysis.domainAnalysis,
    contentAnalysis: analysis.contentAnalysis,
  });

  logger.info(
    `Scanned ${normalizedUrl} -> ${risk.prediction} (${risk.riskLevel}, score=${risk.riskScore}) in ${Date.now() - started}ms`
  );

  return {
    url: normalizedUrl,
    scannedAt: new Date().toISOString(),
    processingTimeMs: Date.now() - started,

    prediction: risk.prediction,
    confidence: Number((mlResult.confidence * 100).toFixed(1)),

    riskScore: risk.riskScore,
    riskLevel: risk.riskLevel,
    recommendation: risk.recommendation,

    suspiciousFactors: analysis.suspiciousFactors,

    urlAnalysis: toPublicSection(analysis.urlAnalysis),
    domainAnalysis: toPublicSection(analysis.domainAnalysis),
    contentAnalysis: toPublicSection(analysis.contentAnalysis),

    mlModel: {
      prediction: mlResult.prediction,
      probabilityPhishing: Number(mlResult.probability.toFixed(4)),
      confidence: Number(mlResult.confidence.toFixed(4)),
      modelVersion: mlResult.modelVersion,
      isFallback: mlResult.isFallback,
      topFeatures: mlResult.topFeatures,
    },
  };
}

function toPublicSection(section) {
  return {
    safe: section.safe,
    score: section.score,
    available: section.available !== false,
    reasons: section.reasons,
    details: section.details,
  };
}

function average(values) {
  const nums = values.filter((v) => typeof v === "number" && !Number.isNaN(v));
  if (nums.length === 0) return 0;
  return nums.reduce((a, b) => a + b, 0) / nums.length;
}

module.exports = { scanUrl };
