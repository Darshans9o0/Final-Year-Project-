const axios = require("axios");
const config = require("../config");
const logger = require("../utils/logger");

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

function fallbackPredict(heuristicScore) {
  const probability = clamp01(heuristicScore / 100);
  return {
    prediction: probability >= 0.5 ? "phishing" : "legitimate",
    probability,
    confidence: 0.5,
    modelVersion: "heuristic-fallback-v1",
    topFeatures: [],
    isFallback: true,
  };
}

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
