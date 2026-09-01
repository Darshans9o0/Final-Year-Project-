const net = require("net");
const dns = require("dns").promises;
const { lookupDomainWhois } = require("../../utils/whoisClient");
const logger = require("../../utils/logger");

/**
 * Extracts the registrable domain (very small eTLD+1 approximation — good
 * enough for the common case; not a full public-suffix-list implementation).
 */
function getRegistrableDomain(hostname) {
  if (net.isIP(hostname)) return hostname;
  const labels = hostname.split(".");
  if (labels.length <= 2) return hostname;
  return labels.slice(-2).join(".");
}

/**
 * Resolves via `fn`, distinguishing "queried successfully and found nothing"
 * (ok: true, records: []) from "the query itself failed" (ok: false). Some
 * sandboxed/restricted network environments only permit `dns.lookup`
 * (OS resolver) and block raw `dns.resolve*` queries (direct port-53
 * lookups) — in that case we must not treat the failure as "no such
 * record", or every domain gets penalized regardless of reality.
 */
async function safeResolve(fn, hostname) {
  try {
    const records = await fn(hostname);
    return { ok: true, records };
  } catch (err) {
    logger.debug(`DNS query failed for ${hostname}: ${err.message}`);
    return { ok: false, records: [] };
  }
}

async function analyzeDomain(hostname) {
  const registrableDomain = getRegistrableDomain(hostname);
  const isIpHost = net.isIP(hostname) !== 0;
  const reasons = [];
  const features = {};
  let score = 0;

  // `dns.lookup` goes through the OS resolver (getaddrinfo) and is the same
  // path used to actually connect to the host, so it's the authoritative
  // "does this resolve at all" signal — more reliable across environments
  // than raw `dns.resolve4`, which some networks block outright.
  const lookupResult = isIpHost
    ? { ok: true, records: [{ address: hostname }] }
    : await safeResolve((h) => dns.lookup(h, { all: true }), hostname);

  const [mxResult, nsResult, whois] = await Promise.all([
    isIpHost ? { ok: false, records: [] } : safeResolve((h) => dns.resolveMx(h), hostname),
    isIpHost ? { ok: false, records: [] } : safeResolve((h) => dns.resolveNs(h), registrableDomain),
    isIpHost
      ? Promise.resolve({ available: false, reason: "WHOIS does not apply to raw IP addresses." })
      : lookupDomainWhois(registrableDomain).catch((err) => {
          logger.debug(`WHOIS unavailable: ${err.message}`);
          return { available: false, reason: "WHOIS lookup error" };
        }),
  ]);

  features.hasARecord = lookupResult.ok ? lookupResult.records.length > 0 : null; // null = unknown
  if (lookupResult.ok && !features.hasARecord) {
    score += 20;
    reasons.push("Domain does not resolve to any IP address");
  }

  features.hasMxRecord = mxResult.ok ? mxResult.records.length > 0 : null;
  features.hasNsRecord = nsResult.ok ? nsResult.records.length > 0 : null;
  if (nsResult.ok && !features.hasNsRecord) {
    score += 10;
    reasons.push("Domain has no authoritative nameservers on record");
  }

  features.whoisAvailable = whois.available;
  if (whois.available) {
    features.registrar = whois.registrar;
    features.domainAgeDays = whois.ageInDays;
    features.domainCreationDate = whois.creationDate;

    if (typeof whois.ageInDays === "number") {
      if (whois.ageInDays < 30) {
        score += 30;
        reasons.push(`Domain was registered very recently (${whois.ageInDays} days ago)`);
      } else if (whois.ageInDays < 180) {
        score += 15;
        reasons.push(`Domain is relatively new (${whois.ageInDays} days old)`);
      }
    }
  } else if (!isIpHost) {
    // Missing WHOIS data is a weak signal, not a strong one — many
    // legitimate domains use privacy-protected/registrar-restricted WHOIS.
    score += 5;
    reasons.push("Domain registration details could not be verified (WHOIS unavailable)");
  }

  features.registrableDomain = registrableDomain;
  features.isIpHost = isIpHost;

  score = Math.max(0, Math.min(100, score));

  const tri = (ok, value, trueLabel, falseLabel) => (!ok ? "Unknown" : value ? trueLabel : falseLabel);

  return {
    score,
    safe: score < 40,
    reasons,
    features,
    details: [
      { label: "Domain", value: registrableDomain },
      {
        label: "DNS Resolution",
        value: tri(lookupResult.ok, features.hasARecord, "Resolves", "Missing"),
        flagged: lookupResult.ok && !features.hasARecord,
      },
      {
        label: "Nameservers",
        value: nsResult.ok ? (features.hasNsRecord ? `${nsResult.records.length} found` : "None found") : "Unknown",
        flagged: nsResult.ok && !features.hasNsRecord,
      },
      { label: "Mail Server (MX)", value: tri(mxResult.ok, features.hasMxRecord, "Present", "None") },
      {
        label: "Domain Age",
        value: whois.available && typeof whois.ageInDays === "number" ? `${whois.ageInDays} days` : "Unknown",
        flagged: whois.available && typeof whois.ageInDays === "number" && whois.ageInDays < 180,
      },
      { label: "Registrar", value: whois.available && whois.registrar ? whois.registrar : "Unknown" },
    ],
  };
}

module.exports = { analyzeDomain, getRegistrableDomain };
