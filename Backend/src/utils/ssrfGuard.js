const dns = require("dns").promises;
const net = require("net");
const axios = require("axios");
const AppError = require("./AppError");
const config = require("../config");
const logger = require("./logger");

/**
 * SSRF protection for any outbound fetch we make to a *user-submitted* target
 * (the scanned webpage). Never used for calls to our own ML service, which
 * is a trusted, operator-configured endpoint.
 *
 * Strategy: resolve the hostname ourselves, reject if any resolved address
 * is private/reserved/loopback/link-local, then connect directly to that
 * validated IP (via axios' `lookup` override) so a DNS response cannot
 * change between our check and the actual request (TOCTOU/"DNS rebinding").
 * Every redirect hop is re-validated the same way.
 */

const BLOCKED_HOSTNAMES = new Set(["localhost", "localhost.localdomain", "metadata.google.internal"]);

function ipv4ToLong(ip) {
  return ip.split(".").reduce((acc, octet) => (acc << 8) + Number(octet), 0) >>> 0;
}

function isPrivateIPv4(ip) {
  const ranges = [
    ["0.0.0.0", 8],
    ["10.0.0.0", 8],
    ["100.64.0.0", 10], // CGNAT
    ["127.0.0.0", 8], // loopback
    ["169.254.0.0", 16], // link-local / cloud metadata
    ["172.16.0.0", 12],
    ["192.0.0.0", 24], // IETF protocol assignments
    ["192.0.2.0", 24], // TEST-NET-1
    ["192.168.0.0", 16],
    ["198.18.0.0", 15], // benchmarking
    ["198.51.100.0", 24], // TEST-NET-2
    ["203.0.113.0", 24], // TEST-NET-3
    ["224.0.0.0", 4], // multicast
    ["240.0.0.0", 4], // reserved
  ];
  const target = ipv4ToLong(ip);
  return ranges.some(([base, prefix]) => {
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return (target & mask) === (ipv4ToLong(base) & mask);
  });
}

function isPrivateIPv6(ip) {
  const normalized = ip.toLowerCase();
  if (normalized === "::1") return true; // loopback
  if (normalized === "::") return true; // unspecified
  if (normalized.startsWith("::ffff:")) {
    // IPv4-mapped IPv6 address — check the embedded IPv4.
    const embedded = normalized.split(":").pop();
    if (net.isIPv4(embedded)) return isPrivateIPv4(embedded);
  }
  if (/^fe[89ab][0-9a-f]:/.test(normalized)) return true; // link-local fe80::/10
  if (/^f[cd][0-9a-f]{2}:/.test(normalized)) return true; // unique local fc00::/7
  return false;
}

function isPrivateOrReservedIp(ip) {
  if (net.isIPv4(ip)) return isPrivateIPv4(ip);
  if (net.isIPv6(ip)) return isPrivateIPv6(ip);
  return true; // unknown format — fail closed
}

/**
 * Resolves a hostname and throws if it is not safe to connect to. Returns
 * the list of validated addresses (dns.LookupAddress[]) on success.
 */
async function assertPublicHost(hostname) {
  if (BLOCKED_HOSTNAMES.has(hostname.toLowerCase())) {
    throw new AppError(`Refusing to fetch internal host "${hostname}".`, 400, "BLOCKED_HOST");
  }

  // A bare IP literal typed directly as the hostname.
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new AppError(`Refusing to fetch private/reserved IP "${hostname}".`, 400, "BLOCKED_HOST");
    }
    return [{ address: hostname, family: net.isIP(hostname) }];
  }

  let addresses;
  try {
    addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch (err) {
    throw new AppError(`Could not resolve host "${hostname}".`, 400, "DNS_RESOLUTION_FAILED");
  }

  if (!addresses || addresses.length === 0) {
    throw new AppError(`Host "${hostname}" did not resolve to any address.`, 400, "DNS_RESOLUTION_FAILED");
  }

  const blocked = addresses.filter((a) => isPrivateOrReservedIp(a.address));
  if (blocked.length > 0) {
    logger.warn(`SSRF guard blocked ${hostname} -> ${blocked.map((b) => b.address).join(", ")}`);
    throw new AppError(
      `Host "${hostname}" resolves to a private/internal address and cannot be scanned.`,
      400,
      "BLOCKED_HOST"
    );
  }

  return addresses;
}

/**
 * Fetches a URL as plain text/HTML with SSRF protection, a hard timeout, a
 * response size cap, and manual (re-validated) redirect handling. Never
 * executes any script from the page — this is a raw byte fetch only.
 */
async function safeFetch(targetUrl, { timeoutMs, maxBytes, maxRedirects } = {}) {
  const effectiveTimeout = timeoutMs ?? config.contentFetch.timeoutMs;
  const effectiveMaxBytes = maxBytes ?? config.contentFetch.maxBytes;
  const effectiveMaxRedirects = maxRedirects ?? config.contentFetch.maxRedirects;

  let currentUrl = new URL(targetUrl);
  let redirectCount = 0;

  for (;;) {
    if (!["http:", "https:"].includes(currentUrl.protocol)) {
      throw new AppError(`Unsupported redirect scheme "${currentUrl.protocol}".`, 400, "BLOCKED_HOST");
    }

    const validatedAddresses = await assertPublicHost(currentUrl.hostname);
    const resolvedIp = validatedAddresses[0].address;

    let response;
    try {
      response = await axios.get(currentUrl.toString(), {
        timeout: effectiveTimeout,
        maxRedirects: 0,
        maxContentLength: effectiveMaxBytes,
        maxBodyLength: effectiveMaxBytes,
        responseType: "text",
        transformResponse: [(data) => data], // keep raw text, never eval/parse as JS
        validateStatus: (status) => status < 500,
        decompress: true,
        headers: {
          "User-Agent": "PhishCatcherBot/1.0 (+security-scan)",
          Accept: "text/html,application/xhtml+xml",
        },
        // Pin the connection to the address we already validated so a DNS
        // record can't change between the check above and the real request.
        lookup: (_hostname, options, callback) => {
          if (options.all) return callback(null, validatedAddresses);
          callback(null, resolvedIp, net.isIP(resolvedIp));
        },
      });
    } catch (err) {
      if (err instanceof AppError) throw err;
      if (err.code === "ECONNABORTED" || err.message?.includes("timeout")) {
        throw new AppError("Timed out fetching the target page.", 504, "FETCH_TIMEOUT");
      }
      throw new AppError(`Failed to fetch the target page: ${err.message}`, 502, "FETCH_FAILED");
    }

    if ([301, 302, 303, 307, 308].includes(response.status) && response.headers.location) {
      redirectCount += 1;
      if (redirectCount > effectiveMaxRedirects) {
        throw new AppError("Too many redirects.", 400, "TOO_MANY_REDIRECTS");
      }
      currentUrl = new URL(response.headers.location, currentUrl);
      continue;
    }

    return {
      status: response.status,
      headers: response.headers,
      body: typeof response.data === "string" ? response.data : String(response.data ?? ""),
      finalUrl: currentUrl.toString(),
      redirectCount,
    };
  }
}

module.exports = { assertPublicHost, isPrivateOrReservedIp, safeFetch };
