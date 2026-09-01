const { verifyToken } = require("../utils/jwt");
const AppError = require("../utils/AppError");

function extractToken(req) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");
  return scheme === "Bearer" && token ? token : null;
}

/** For routes that must be authenticated (scan history, /me). */
function requireAuth(req, res, next) {
  const token = extractToken(req);
  if (!token) {
    return next(new AppError("Authentication required.", 401, "AUTH_REQUIRED"));
  }
  try {
    const payload = verifyToken(token);
    req.user = { id: payload.sub, email: payload.email };
    next();
  } catch {
    next(new AppError("Invalid or expired token.", 401, "INVALID_TOKEN"));
  }
}

/**
 * For routes that work with or without a logged-in user (POST /api/scan) —
 * attaches req.user when a valid token is present, otherwise proceeds
 * anonymously. Never rejects the request, so existing unauthenticated
 * callers (the Chrome extension, the current frontend) are unaffected.
 */
function optionalAuth(req, res, next) {
  const token = extractToken(req);
  if (!token) return next();
  try {
    const payload = verifyToken(token);
    req.user = { id: payload.sub, email: payload.email };
  } catch {
    // invalid/expired token on an optional route — proceed anonymously
    // rather than failing a scan over a stale token.
  }
  next();
}

module.exports = { requireAuth, optionalAuth };
