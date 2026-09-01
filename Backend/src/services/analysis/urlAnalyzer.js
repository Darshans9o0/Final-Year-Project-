/**
 * Pure, static, lexical analysis of the URL string itself — no network
 * calls. Produces both machine-friendly features (for the ML service) and
 * human-friendly details/reasons (for the response).
 */

const SUSPICIOUS_KEYWORDS = [
  "verify", "secure", "account", "update", "confirm", "login", "signin",
  "banking", "wallet", "password", "webscr", "suspend", "unlock", "invoice",
  "billing", "recover", "support",
];

const KNOWN_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "adf.ly", "cutt.ly", "rebrand.ly", "shorte.st", "tiny.cc",
]);

const HIGH_ABUSE_TLDS = new Set([
  "zip", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link",
  "review", "country", "kim", "party", "gdn", "loan", "men", "date",
]);

function countOccurrences(str, char) {
  return str.split(char).length - 1;
}

function analyzeUrl(urlObject) {
  const fullUrl = urlObject.toString();
  const hostname = urlObject.hostname;
  const labels = hostname.split(".");
  const tld = labels.length > 1 ? labels[labels.length - 1] : "";
  const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");

  const reasons = [];
  const features = {};
  let score = 0;

  // --- length ---
  features.urlLength = fullUrl.length;
  if (fullUrl.length > 75) {
    score += 10;
    reasons.push("URL is unusually long");
  }

  // --- IP address as host ---
  features.hasIpHost = isIpHost;
  if (isIpHost) {
    score += 25;
    reasons.push("URL uses a raw IP address instead of a domain name");
  }

  // --- @ symbol (credential-stuffing / redirect trick) ---
  features.hasAtSymbol = fullUrl.includes("@");
  if (features.hasAtSymbol) {
    score += 20;
    reasons.push('URL contains an "@" symbol, which can hide the real destination');
  }

  // --- hyphens in host (brand impersonation pattern) ---
  const hyphenCount = countOccurrences(hostname, "-");
  features.hyphenCount = hyphenCount;
  if (hyphenCount >= 2) {
    score += 15;
    reasons.push(`Domain contains ${hyphenCount} hyphens, a common spoofing pattern`);
  }

  // --- subdomain depth ---
  const subdomainCount = Math.max(0, labels.length - 2);
  features.subdomainCount = subdomainCount;
  if (subdomainCount >= 3) {
    score += 15;
    reasons.push("Domain has an excessive number of subdomains");
  }

  // --- HTTPS ---
  features.isHttps = urlObject.protocol === "https:";
  if (!features.isHttps) {
    score += 15;
    reasons.push("Connection is not encrypted (no HTTPS)");
  }

  // --- non-standard port ---
  const port = urlObject.port ? Number(urlObject.port) : features.isHttps ? 443 : 80;
  features.port = port;
  features.hasNonStandardPort = ![80, 443].includes(port);
  if (features.hasNonStandardPort) {
    score += 10;
    reasons.push(`URL uses a non-standard port (${port})`);
  }

  // --- punycode / homograph ---
  features.isPunycode = labels.some((label) => label.startsWith("xn--"));
  if (features.isPunycode) {
    score += 20;
    reasons.push("Domain uses punycode encoding, often used to imitate other brands");
  }

  // --- known URL shortener ---
  features.isShortener = KNOWN_SHORTENERS.has(hostname);
  if (features.isShortener) {
    score += 10;
    reasons.push("URL was created with a link-shortening service, hiding the real destination");
  }

  // --- suspicious keywords ---
  const lowerUrl = fullUrl.toLowerCase();
  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => lowerUrl.includes(kw));
  features.suspiciousKeywordCount = matchedKeywords.length;
  if (matchedKeywords.length > 0) {
    score += Math.min(20, matchedKeywords.length * 7);
    reasons.push(`URL contains credential-lure keywords: ${matchedKeywords.slice(0, 3).join(", ")}`);
  }

  // --- TLD reputation ---
  features.tld = tld;
  features.isHighAbuseTld = HIGH_ABUSE_TLDS.has(tld);
  if (features.isHighAbuseTld) {
    score += 15;
    reasons.push(`.${tld} is a top-level domain frequently associated with abuse`);
  }

  // --- special character density ---
  const specialCharCount = (fullUrl.match(/[^a-zA-Z0-9:/.\-_?&=%]/g) || []).length;
  features.specialCharCount = specialCharCount;
  if (specialCharCount > 3) {
    score += 10;
    reasons.push("URL contains an unusual number of special characters");
  }

  // --- digit density in host ---
  const digitCount = (hostname.match(/[0-9]/g) || []).length;
  const digitRatio = hostname.length > 0 ? digitCount / hostname.length : 0;
  features.hostDigitRatio = Number(digitRatio.toFixed(2));
  if (digitRatio >= 0.2) {
    score += 10;
    reasons.push("Domain has an unusually high proportion of digits");
  }

  // --- query/path complexity ---
  features.pathDepth = urlObject.pathname.split("/").filter(Boolean).length;
  features.queryParamCount = Array.from(urlObject.searchParams.keys()).length;

  score = Math.max(0, Math.min(100, score));

  return {
    score,
    safe: score < 40,
    reasons,
    features,
    details: [
      { label: "URL Length", value: features.urlLength > 75 ? `Excessive (${features.urlLength})` : "Normal", flagged: features.urlLength > 75 },
      { label: "IP Address as Host", value: isIpHost ? "Yes" : "No", flagged: isIpHost },
      { label: "HTTPS", value: features.isHttps ? "Yes" : "No", flagged: !features.isHttps },
      { label: "Hyphens in Domain", value: String(hyphenCount), flagged: hyphenCount >= 2 },
      { label: "Subdomains", value: String(subdomainCount), flagged: subdomainCount >= 3 },
      { label: "Punycode / IDN", value: features.isPunycode ? "Yes" : "No", flagged: features.isPunycode },
      { label: "URL Shortener", value: features.isShortener ? "Yes" : "No", flagged: features.isShortener },
      { label: "Suspicious Keywords", value: matchedKeywords.length ? matchedKeywords.join(", ") : "None", flagged: matchedKeywords.length > 0 },
      { label: "TLD Reputation", value: features.isHighAbuseTld ? `High-risk (.${tld})` : "Normal", flagged: features.isHighAbuseTld },
    ],
  };
}

module.exports = { analyzeUrl };
