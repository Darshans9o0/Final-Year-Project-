const AppError = require("./AppError");

const ALLOWED_PROTOCOLS = new Set(["http:", "https:"]);

function validateAndNormalizeUrl(input) {
  if (typeof input !== "string" || input.trim().length === 0) {
    throw new AppError("A URL is required.", 400, "INVALID_URL");
  }

  let candidate = input.trim();

  if (candidate.length > 2048) {
    throw new AppError("URL is too long.", 400, "INVALID_URL");
  }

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

  if (!isPlausibleHost(hostname)) {
    throw new AppError(
      "Please enter a valid website address, for example example.com or https://example.com/login.",
      400,
      "INVALID_URL"
    );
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

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

function isIpLiteral(hostname) {
  if (hostname.startsWith("[") && hostname.endsWith("]")) return true;
  const m = IPV4_RE.exec(hostname);
  return Boolean(m) && m.slice(1).every((part) => Number(part) <= 255);
}

// A real web host is an IP address or a dotted domain name ending in an alphabetic TLD.
function isPlausibleHost(hostname) {
  if (isIpLiteral(hostname)) return true;
  if (hostname.length > 253) return false;
  const labels = hostname.split(".");
  if (labels.length < 2) return false;
  if (!labels.every((label) => LABEL_RE.test(label))) return false;
  return TLD_RE.test(labels[labels.length - 1]);
}

module.exports = { validateAndNormalizeUrl, isIpLiteral };
