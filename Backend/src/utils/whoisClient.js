const net = require("net");
const config = require("../config");
const logger = require("./logger");

const IANA_WHOIS = "whois.iana.org";

function queryWhois(server, query, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: server, port: 43 });
    let data = "";
    let settled = false;

    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(result);
    };

    const timer = setTimeout(() => finish(new Error(`WHOIS query to ${server} timed out`)), timeoutMs);

    socket.on("connect", () => socket.write(`${query}\r\n`));
    socket.on("data", (chunk) => {
      data += chunk.toString("utf8");
      // Bound response size so a misbehaving server can't exhaust memory.
      if (data.length > 100_000) socket.destroy();
    });
    socket.on("end", () => finish(null, data));
    socket.on("close", () => finish(null, data));
    socket.on("error", (err) => finish(err));
  });
}

function extractReferralServer(ianaResponse) {
  const match = ianaResponse.match(/refer:\s*([^\s]+)/i);
  return match ? match[1] : null;
}

function parseField(raw, patterns) {
  for (const pattern of patterns) {
    const match = raw.match(pattern);
    if (match && match[1]) return match[1].trim();
  }
  return null;
}

function parseWhois(raw) {
  const creationDate = parseField(raw, [
    /Creation Date:\s*(.+)/i,
    /created(?:\s*on)?:\s*(.+)/i,
    /Registered on:\s*(.+)/i,
    /Registration Time:\s*(.+)/i,
  ]);
  const registrar = parseField(raw, [/Registrar:\s*(.+)/i, /Sponsoring Registrar:\s*(.+)/i]);
  const expiryDate = parseField(raw, [
    /Registry Expiry Date:\s*(.+)/i,
    /Expiration Date:\s*(.+)/i,
    /paid-till:\s*(.+)/i,
  ]);

  let ageInDays = null;
  let parsedCreationDate = null;
  if (creationDate) {
    const asDate = new Date(creationDate.trim());
    if (!Number.isNaN(asDate.getTime())) {
      parsedCreationDate = asDate.toISOString();
      ageInDays = Math.floor((Date.now() - asDate.getTime()) / (1000 * 60 * 60 * 24));
    }
  }

  return {
    registrar: registrar || null,
    creationDate: parsedCreationDate,
    expiryDate: expiryDate ? expiryDate.trim() : null,
    ageInDays,
  };
}

/**
 * Best-effort WHOIS lookup for a registrable domain (e.g. "example.com").
 * Never throws — returns { available: false, reason } on any failure so
 * callers can treat domain-age data as optional enrichment.
 */
async function lookupDomainWhois(domain) {
  const timeoutMs = config.whois.timeoutMs;
  try {
    const ianaResponse = await queryWhois(IANA_WHOIS, domain, timeoutMs);
    const referralServer = extractReferralServer(ianaResponse);
    if (!referralServer) {
      return { available: false, reason: "No WHOIS referral server found for this TLD." };
    }

    const raw = await queryWhois(referralServer, domain, timeoutMs);
    const parsed = parseWhois(raw);

    if (!parsed.creationDate && !parsed.registrar) {
      return { available: false, reason: "WHOIS response did not contain parsable registration data." };
    }

    return { available: true, ...parsed };
  } catch (err) {
    logger.debug(`WHOIS lookup failed for ${domain}: ${err.message}`);
    return { available: false, reason: "WHOIS lookup failed or timed out." };
  }
}

module.exports = { lookupDomainWhois };
