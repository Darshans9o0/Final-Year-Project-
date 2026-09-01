const axios = require("axios");
const config = require("../config");
const logger = require("../utils/logger");

/**
 * Talks to the Python ML microservice (Random Forest classifier).
 *
 * This module is intentionally the *only* place that knows the ML service's
 * request/response shape and endpoint — swapping the model, reframing it as
 * a different algorithm, or moving it behind a queue only touches this file.
 *
 * Expected upstream contract (Python service):
 *   POST {ML_SERVICE_URL}/predict   (ML_SERVICE_URL is a base URL, e.g. http://localhost:8000)
 *   body: { url, features: { ... } }
 *   response: {
 *     prediction: "phishing" | "legitimate",
 *     probability_phishing: number,   // 0..1
 *     confidence: number,             // 0..1
 *     model_version?: string,
 *     top_features?: [{ name, importance }]
 *   }
 *
 * If the service is down/unreachable and ML_FALLBACK_ENABLED=true, a local
 * rule-based estimate is returned instead so the rest of the pipeline
 * (Phase 1) keeps working before the Python service exists.
 */

async function callMlService(url, features) {
  const response = await axios.post(
    config.ml.predictUrl,
    { url, features },
    {
      timeout: config.ml.timeoutMs,
      headers: { "Content-Type": "application/json" },
      validateStatus: (status) => status === 200,
    }
  );

  const data = response.data || {};
  const probabilityPhishing = clamp01(data.probability_phishing ?? data.probabilityPhishing);
  const prediction = data.prediction === "phishing" || data.prediction === "legitimate"
    ? data.prediction
    : probabilityPhishing >= 0.5 ? "phishing" : "legitimate";

  return {
    prediction,
    probability: probabilityPhishing,
    confidence: clamp01(data.confidence ?? Math.abs(probabilityPhishing - 0.5) * 2 + 0.5),
    modelVersion: data.model_version || data.modelVersion || "unknown",
    topFeatures: Array.isArray(data.top_features) ? data.top_features : [],
    isFallback: false,
  };
}

function clamp01(value) {
  const n = Number(value);
  if (Number.isNaN(n)) return 0;
  return Math.max(0, Math.min(1, n));
}

/**
 * Deterministic, dependency-free stand-in for the Random Forest model.
 * Only used when the real ML service is unreachable and fallback is enabled.
 * Combines the heuristic feature scores already computed for the response.
 */
function fallbackPredict(heuristicScore /* 0..100 */) {
  const probability = clamp01(heuristicScore / 100);
  return {
    prediction: probability >= 0.5 ? "phishing" : "legitimate",
    probability,
    confidence: 0.5, // low confidence — this is not a real model output
    modelVersion: "heuristic-fallback-v1",
    topFeatures: [],
    isFallback: true,
  };
}

/**
 * @param {string} url - normalized URL being scanned
 * @param {object} features - flattened feature bag from analysisService
 * @param {number} heuristicScoreForFallback - 0..100, used only if the ML call fails
 */
async function getPrediction(url, features, heuristicScoreForFallback = 0) {
  try {
    return await callMlService(url, features);
  } catch (err) {
    logger.warn(`ML service call failed (${err.message}).`);

    if (!config.ml.fallbackEnabled) {
      const upstreamError = new Error("ML service is unavailable.");
      upstreamError.statusCode = 502;
      upstreamError.code = "ML_SERVICE_UNAVAILABLE";
      throw upstreamError;
    }

    logger.warn("Falling back to local heuristic prediction.");
    return fallbackPredict(heuristicScoreForFallback);
  }
}

module.exports = { getPrediction };
