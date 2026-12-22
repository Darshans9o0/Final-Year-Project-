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

  // "mailto:x", "javascript:x", "tel:1" have a scheme but no "//"; reject them
  // instead of prefixing https://. "example.com:8080" (a port) is not a scheme.
  const bareScheme = /^([a-zA-Z][a-zA-Z\d+\-.]*):(?!\/\/)(?!\d)/.exec(candidate);
  if (bareScheme && !/^https?$/i.test(bareScheme[1])) {
    throw new AppError(
      `Unsupported URL scheme "${bareScheme[1].toLowerCase()}:". Only http and https website addresses can be scanned.`,
      400,
      "INVALID_URL"
    );
  }

  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  // The URL parser turns "12345" or "0x7f000001" into an IPv4 address; only
  // accept an IP when it was typed as a normal dotted or bracketed address.
  const typedHost = (/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\/(?:[^@/?#]*@)?(\[[^\]]*\]|[^/?#:]*)/.exec(candidate) || [])[1] || "";
  if (/^[\d.]+$|^0x/i.test(typedHost) && !IPV4_RE.test(typedHost)) {
    throw new AppError(
      "Please enter a valid website address, for example example.com or https://example.com/login.",
      400,
      "INVALID_URL"
    );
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
  if (hostname === "0.0.0.0" || hostname === "[::]") return false;
  if (isIpLiteral(hostname)) return true;
  if (hostname.length > 253) return false;
  const labels = hostname.split(".");
  if (labels.length < 2) return false;
  if (!labels.every((label) => LABEL_RE.test(label))) return false;
  return TLD_RE.test(labels[labels.length - 1]);
}

module.exports = { validateAndNormalizeUrl, isIpLiteral };
