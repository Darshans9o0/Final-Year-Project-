const dns = require("dns").promises;
const config = require("../config");

// This project's own website(s): the frontend origins the API serves (CORS_ORIGIN)
// plus TRUSTED_SITE_HOSTS. They sit on shared hosting (vercel.app), which the
// free-hosting rule would otherwise flag.
const OWN_SITE_HOSTS = new Set(
  [
    ...config.corsOrigin.map((origin) => {
      try {
        return new URL(origin).hostname;
      } catch {
        return "";
      }
    }),
    ...(process.env.TRUSTED_SITE_HOSTS || "").split(","),
  ]
    .map((host) => host.trim().toLowerCase())
    .filter((host) => host && host !== "localhost")
);
const { validateAndNormalizeUrl, isIpLiteral } = require("../utils/validateUrl");
const { runAnalysis } = require("./analysisService");
const mlService = require("./mlService");
const { calculateRisk } = require("../utils/riskEngine");
const logger = require("../utils/logger");

async function scanUrl(rawUrl) {
  const started = Date.now();
  const { normalizedUrl, urlObject, hostname } = validateAndNormalizeUrl(rawUrl);

  const [analysis, quickDnsResult] = await Promise.all([
    runAnalysis({ urlObject, hostname }),
    checkDomainExists(hostname),
  ]);
  // Domains with dead nameservers time out the quick check; the page fetcher
  // waits for the full DNS answer, so its "could not resolve" settles it.
  const fetchCouldNotResolve =
    analysis.contentAnalysis.available === false &&
    /could not resolve host|did not resolve/i.test(analysis.contentAnalysis.reason || "");
  const domainExists = quickDnsResult === null && fetchCouldNotResolve ? false : quickDnsResult;
  if (domainExists === false) {
    analysis.suspiciousFactors.unshift(
      "Website does not exist — the domain has no working DNS record, so no site can be reached (fake, mistyped or taken down)"
    );
  }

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
    domainExists,
  });

  if (OWN_SITE_HOSTS.has(hostname)) {
    risk.riskScore = Math.min(risk.riskScore, 5);
    risk.riskLevel = "LOW";
    risk.prediction = "legitimate";
    risk.recommendation = "This is the official PhishCatcher website. It is safe to use.";
    analysis.suspiciousFactors.length = 0;
  }

  logger.info(
    `Scanned ${normalizedUrl} -> ${risk.prediction} (${risk.riskLevel}, score=${risk.riskScore}) in ${Date.now() - started}ms`
  );

  return {
    url: normalizedUrl,
    // Exactly what the user typed, for display; `url` is the full form that was analysed.
    inputUrl: rawUrl.trim(),
    scannedAt: new Date().toISOString(),
    processingTimeMs: Date.now() - started,

    prediction: risk.prediction,
    domainExists,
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

// true = resolves, false = definitely no such domain, null = unknown (timeout
// or resolver error), so a flaky resolver never changes the verdict.
const DNS_CHECK_TIMEOUT_MS = 3000;

async function checkDomainExists(hostname) {
  if (isIpLiteral(hostname)) return true;
  let timer;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => resolve(null), DNS_CHECK_TIMEOUT_MS);
  });
  try {
    return await Promise.race([dns.lookup(hostname).then(() => true), timeout]);
  } catch (err) {
    return err && (err.code === "ENOTFOUND" || err.code === "ENODATA") ? false : null;
  } finally {
    clearTimeout(timer);
  }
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
