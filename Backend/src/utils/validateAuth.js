const AppError = require("./AppError");

// Deliberately simple (matches validateUrl.js's approach elsewhere in this
// codebase) — good enough to reject obvious garbage, not a full RFC 5322
// parser.
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MIN_PASSWORD_LENGTH = 8;

function validateRegistration(body) {
  const { email, password, name } = body || {};

  if (typeof email !== "string" || !EMAIL_RE.test(email.trim())) {
    throw new AppError("A valid email address is required.", 400, "INVALID_EMAIL");
  }
  if (typeof password !== "string" || password.length < MIN_PASSWORD_LENGTH) {
    throw new AppError(`Password must be at least ${MIN_PASSWORD_LENGTH} characters.`, 400, "WEAK_PASSWORD");
  }
  if (name !== undefined && name !== null && typeof name !== "string") {
    throw new AppError("Name must be a string.", 400, "INVALID_NAME");
  }

  return {
    email: email.trim().toLowerCase(),
    password,
    name: typeof name === "string" ? name.trim().slice(0, 100) || null : null,
  };
}

function validateLogin(body) {
  const { email, password } = body || {};

  if (typeof email !== "string" || !email.trim()) {
    throw new AppError("Email is required.", 400, "MISSING_EMAIL");
  }
  if (typeof password !== "string" || !password) {
    throw new AppError("Password is required.", 400, "MISSING_PASSWORD");
  }

  return { email: email.trim().toLowerCase(), password };
}

module.exports = { validateRegistration, validateLogin };
