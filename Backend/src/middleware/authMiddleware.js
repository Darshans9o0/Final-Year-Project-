const { verifyToken } = require("../utils/jwt");
const AppError = require("../utils/AppError");

function extractToken(req) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");
  return scheme === "Bearer" && token ? token : null;
}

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

function optionalAuth(req, res, next) {
  const token = extractToken(req);
  if (!token) return next();
  try {
    const payload = verifyToken(token);
    req.user = { id: payload.sub, email: payload.email };
  } catch {
  }
  next();
}

module.exports = { requireAuth, optionalAuth };
