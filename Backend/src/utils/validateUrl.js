const AppError = require("./AppError");

const ALLOWED_PROTOCOLS = new Set(["http:", "https:"]);

/**
 * Validates and normalizes a user-submitted URL string.
 *
 * - Trims whitespace, defaults to "https://" when no scheme is given.
 * - Rejects anything that isn't http/https (no file:, javascript:, data:, ftp:, etc).
 * - Rejects malformed input, empty hostnames, and obviously-too-long strings.
 * - Lowercases + strips a trailing dot from the hostname for consistent comparisons.
 *
 * Returns { raw, normalizedUrl, urlObject, hostname, protocol }.
 * Throws AppError(400) on anything invalid.
 */
function validateAndNormalizeUrl(input) {
  if (typeof input !== "string" || input.trim().length === 0) {
    throw new AppError("A URL is required.", 400, "INVALID_URL");
  }

  let candidate = input.trim();

  if (candidate.length > 2048) {
    throw new AppError("URL is too long.", 400, "INVALID_URL");
  }

  // Add a scheme if the user pasted a bare domain like "example.com".
  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let urlObject;
  try {
    urlObject = new URL(candidate);
  } catch {
    throw new AppError("The submitted value is not a valid URL.", 400, "INVALID_URL");
  }

  if (!ALLOWED_PROTOCOLS.has(urlObject.protocol)) {
    throw new AppError(
      `Unsupported URL scheme "${urlObject.protocol}". Only http and https are allowed.`,
      400,
      "INVALID_URL"
    );
  }

  const hostname = urlObject.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname) {
    throw new AppError("URL is missing a hostname.", 400, "INVALID_URL");
  }

  urlObject.hostname = hostname;

  return {
    raw: input,
    normalizedUrl: urlObject.toString(),
    urlObject,
    hostname,
    protocol: urlObject.protocol,
  };
}

module.exports = { validateAndNormalizeUrl };
