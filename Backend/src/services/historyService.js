const mongoose = require("mongoose");
const Scan = require("../models/Scan");
const logger = require("../utils/logger");

const SAVE_TIMEOUT_MS = 3000;

function withTimeout(promise, ms) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error(`timed out after ${ms}ms`)), ms)),
  ]);
}

/**
 * Persists a completed scan under a user. Best-effort and non-blocking by
 * design: called as a side effect of POST /api/scan after scanService has
 * already produced the response, so a database hiccup here must never fail
 * or meaningfully delay the scan result itself. Returns the saved doc, or
 * null on any failure.
 */
async function saveScan(userId, scanResult) {
  // Check the connection state before attempting the write — with
  // bufferCommands disabled a doomed write still has to run out MongoDB
  // driver server-selection retries (several seconds) before rejecting, so
  // skipping outright when we already know we're disconnected keeps this
  // truly non-blocking instead of just "non-fatal but slow."
  if (mongoose.connection.readyState !== 1) {
    logger.warn(`Skipped saving scan history for user ${userId}: database not connected.`);
    return null;
  }

  const createPromise = Scan.create({
    user: userId,
    url: scanResult.url,
    prediction: scanResult.prediction,
    confidence: scanResult.confidence,
    riskScore: scanResult.riskScore,
    riskLevel: scanResult.riskLevel,
    suspiciousFactors: scanResult.suspiciousFactors || [],
    recommendation: scanResult.recommendation || "",
    modelVersion: scanResult.mlModel?.modelVersion || "unknown",
    isFallback: Boolean(scanResult.mlModel?.isFallback),
    scannedAt: scanResult.scannedAt || new Date(),
  });
  // If the timeout wins the race below, this write may still complete (or
  // fail) later in the background — swallow that so it never surfaces as
  // an unhandled rejection.
  createPromise.catch(() => {});

  try {
    const scan = await withTimeout(createPromise, SAVE_TIMEOUT_MS);
    return scan;
  } catch (err) {
    logger.warn(`Failed to save scan history for user ${userId}: ${err.message}`);
    return null;
  }
}

function toPublicScan(scan) {
  return {
    id: scan._id.toString(),
    url: scan.url,
    prediction: scan.prediction,
    confidence: scan.confidence,
    riskScore: scan.riskScore,
    riskLevel: scan.riskLevel,
    suspiciousFactors: scan.suspiciousFactors,
    recommendation: scan.recommendation,
    modelVersion: scan.modelVersion,
    isFallback: scan.isFallback,
    scannedAt: scan.scannedAt,
    createdAt: scan.createdAt,
  };
}

/** Returns only the requesting user's own scans — never another user's. */
async function getHistory(userId, { page = 1, limit = 20 } = {}) {
  const safeLimit = Math.min(Math.max(parseInt(limit, 10) || 20, 1), 100);
  const safePage = Math.max(parseInt(page, 10) || 1, 1);
  const skip = (safePage - 1) * safeLimit;

  const [scans, total] = await Promise.all([
    Scan.find({ user: userId }).sort({ scannedAt: -1 }).skip(skip).limit(safeLimit).lean(),
    Scan.countDocuments({ user: userId }),
  ]);

  return {
    scans: scans.map(toPublicScan),
    pagination: {
      page: safePage,
      limit: safeLimit,
      total,
      totalPages: Math.max(1, Math.ceil(total / safeLimit)),
    },
  };
}

module.exports = { saveScan, getHistory };
