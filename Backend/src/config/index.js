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

const isProduction = process.env.NODE_ENV === "production";

// Settings that must be supplied explicitly in production; their localhost /
// random defaults are only for local development.
if (isProduction) {
  const missing = ["JWT_SECRET", "MONGODB_URI", "ML_SERVICE_URL", "CORS_ORIGIN"].filter((name) => !process.env[name]);
  if (missing.includes("JWT_SECRET")) {
    throw new Error("[config] JWT_SECRET must be set in production (tokens would break on every restart).");
  }
  if (missing.length > 0) {
    console.error(`[config] Missing production settings: ${missing.join(", ")} — falling back to local defaults.`);
  }
}

const config = {
  env: process.env.NODE_ENV || "development",
  port: toInt(process.env.PORT, 5000),

  // Number of reverse proxies in front of the app (Render: 1). Needed so
  // req.ip — and therefore per-client rate limiting — uses the real client IP.
  trustProxy: toInt(process.env.TRUST_PROXY, isProduction ? 1 : 0),

  // Optional: comma-separated Chrome extension IDs allowed by CORS. When empty,
  // any chrome-extension:// origin is accepted (unpacked installs get random IDs).
  allowedExtensionIds: (process.env.ALLOWED_EXTENSION_IDS || "")
    .split(",")
    .map((id) => id.trim())
    .filter(Boolean),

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
    max: toInt(process.env.RATE_LIMIT_MAX, 60),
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
