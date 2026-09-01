const dns = require("dns").promises;
const net = require("net");
const axios = require("axios");
const AppError = require("./AppError");
const config = require("../config");
const logger = require("./logger");

const BLOCKED_HOSTNAMES = new Set(["localhost", "localhost.localdomain", "metadata.google.internal"]);

function ipv4ToLong(ip) {
  return ip.split(".").reduce((acc, octet) => (acc << 8) + Number(octet), 0) >>> 0;
}

function isPrivateIPv4(ip) {
  const ranges = [
    ["0.0.0.0", 8],
    ["10.0.0.0", 8],
    ["100.64.0.0", 10],
    ["127.0.0.0", 8],
    ["169.254.0.0", 16],
    ["172.16.0.0", 12],
    ["192.0.0.0", 24],
    ["192.0.2.0", 24],
    ["192.168.0.0", 16],
    ["198.18.0.0", 15],
    ["198.51.100.0", 24],
    ["203.0.113.0", 24],
    ["224.0.0.0", 4],
    ["240.0.0.0", 4],
  ];
  const target = ipv4ToLong(ip);
  return ranges.some(([base, prefix]) => {
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return (target & mask) === (ipv4ToLong(base) & mask);
  });
}

function isPrivateIPv6(ip) {
  const normalized = ip.toLowerCase();
  if (normalized === "::1") return true;
  if (normalized === "::") return true;
  if (normalized.startsWith("::ffff:")) {
    const embedded = normalized.split(":").pop();
    if (net.isIPv4(embedded)) return isPrivateIPv4(embedded);
  }
  if (/^fe[89ab][0-9a-f]:/.test(normalized)) return true;
  if (/^f[cd][0-9a-f]{2}:/.test(normalized)) return true;
  return false;
}

function isPrivateOrReservedIp(ip) {
  if (net.isIPv4(ip)) return isPrivateIPv4(ip);
  if (net.isIPv6(ip)) return isPrivateIPv6(ip);
  return true;
}

async function assertPublicHost(hostname) {
  if (BLOCKED_HOSTNAMES.has(hostname.toLowerCase())) {
    throw new AppError(`Refusing to fetch internal host "${hostname}".`, 400, "BLOCKED_HOST");
  }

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
        transformResponse: [(data) => data],
        validateStatus: (status) => status < 500,
        decompress: true,
        headers: {
          "User-Agent": "PhishCatcherBot/1.0 (+security-scan)",
          Accept: "text/html,application/xhtml+xml",
        },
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
