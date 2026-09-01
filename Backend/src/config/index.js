require("dotenv").config();
const crypto = require("crypto");

function toInt(value, fallback) {
  const parsed = parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function toBool(value, fallback) {
  if (value === undefined || value === null || value === "") return fallback;
  return String(value).toLowerCase() === "true";
}

const config = {
  env: process.env.NODE_ENV || "development",
  port: toInt(process.env.PORT, 5000),

  corsOrigin: (process.env.CORS_ORIGIN || "http://localhost:5173")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean),

  ml: (() => {
    const baseUrl = (process.env.ML_SERVICE_URL || "http://localhost:8000").replace(/\/+$/, "");
    return {
      baseUrl,
      predictUrl: `${baseUrl}/predict`,
      healthUrl: `${baseUrl}/health`,
      timeoutMs: toInt(process.env.ML_SERVICE_TIMEOUT_MS, 8000),
      fallbackEnabled: toBool(process.env.ML_FALLBACK_ENABLED, true),
    };
  })(),

  contentFetch: {
    timeoutMs: toInt(process.env.CONTENT_FETCH_TIMEOUT_MS, 8000),
    maxBytes: toInt(process.env.CONTENT_FETCH_MAX_BYTES, 2_000_000),
    maxRedirects: 3,
  },

  whois: {
    timeoutMs: toInt(process.env.WHOIS_TIMEOUT_MS, 4000),
  },

  requestTimeoutMs: toInt(process.env.REQUEST_TIMEOUT_MS, 20000),

  rateLimit: {
    windowMs: toInt(process.env.RATE_LIMIT_WINDOW_MS, 60000),
    max: toInt(process.env.RATE_LIMIT_MAX, 30),
  },

  mongodb: {
    uri: process.env.MONGODB_URI || "",
  },

  jwt: (() => {
    let secret = process.env.JWT_SECRET;
    if (!secret) {
      secret = crypto.randomBytes(48).toString("hex");
      console.warn(
        "[config] JWT_SECRET is not set — using a random secret for this process only. " +
          "Set JWT_SECRET in .env for tokens that survive a restart."
      );
    }
    return {
      secret,
      expiresIn: process.env.JWT_EXPIRES_IN || "7d",
    };
  })(),
};

module.exports = config;
