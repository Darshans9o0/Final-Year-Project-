const { analyzeUrl } = require("./analysis/urlAnalyzer");
const { analyzeDomain } = require("./analysis/domainAnalyzer");
const { analyzeContent } = require("./analysis/contentAnalyzer");
const logger = require("../utils/logger");

/**
 * Runs URL, domain, and content analysis. URL analysis is synchronous/local
 * and can't fail. Domain and content analysis touch the network, so they
 * run concurrently and are individually best-effort — one failing never
 * fails the whole scan.
 */
async function runAnalysis({ urlObject, hostname }) {
  const urlAnalysis = analyzeUrl(urlObject);

  const [domainSettled, contentSettled] = await Promise.allSettled([
    analyzeDomain(hostname),
    analyzeContent(urlObject, hostname),
  ]);

  const domainAnalysis =
    domainSettled.status === "fulfilled"
      ? domainSettled.value
      : degraded("domain", domainSettled.reason);

  const contentAnalysis =
    contentSettled.status === "fulfilled"
      ? contentSettled.value
      : degraded("content", contentSettled.reason);

  const suspiciousFactors = [
    ...urlAnalysis.reasons,
    ...domainAnalysis.reasons,
    ...contentAnalysis.reasons,
  ];

  const features = {
    ...prefixKeys("url", urlAnalysis.features),
    ...prefixKeys("domain", domainAnalysis.features),
    ...prefixKeys("content", contentAnalysis.features),
  };

  return { urlAnalysis, domainAnalysis, contentAnalysis, suspiciousFactors, features };
}

function degraded(kind, reason) {
  logger.warn(`${kind} analysis failed unexpectedly: ${reason?.message || reason}`);
  return {
    available: false,
    reason: reason?.message || "Analysis failed unexpectedly.",
    score: 0,
    safe: true,
    reasons: [],
    features: {},
    details: [{ label: `${kind[0].toUpperCase()}${kind.slice(1)} Analysis`, value: "Unavailable", flagged: false }],
  };
}

function prefixKeys(prefix, obj) {
  return Object.fromEntries(Object.entries(obj || {}).map(([k, v]) => [`${prefix}_${k}`, v]));
}

module.exports = { runAnalysis };
