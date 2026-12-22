const SUSPICIOUS_KEYWORDS = [
  "verify", "secure", "account", "update", "confirm", "login", "signin",
  "banking", "wallet", "password", "webscr", "suspend", "unlock", "invoice",
  "billing", "recover", "support",
];

const KNOWN_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "adf.ly", "cutt.ly", "rebrand.ly", "shorte.st", "tiny.cc", "bl.ink", "lnkd.in",
  "rb.gy", "t.ly", "shorturl.at", "shorturl.lt", "1url.at", "s.id", "v.gd", "qrco.de",
  "bit.do", "tiny.one", "u.to", "clck.ru", "urlz.fr", "short.gy", "surl.li",
]);

const HIGH_ABUSE_TLDS = new Set([
  "zip", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link",
  "review", "country", "kim", "party", "gdn", "loan", "men", "date",
  "online", "store", "site", "shop", "live", "icu", "buzz", "cyou", "rest",
  "monster", "sbs", "cfd", "bond", "quest", "support", "help", "vip", "win",
  "bid", "stream", "racing", "cam", "mom", "lol", "fun", "pw", "website",
]);

const FREE_HOSTING_SUFFIXES = [
  "pages.dev", "workers.dev", "github.io", "gitlab.io", "netlify.app", "vercel.app",
  "web.app", "firebaseapp.com", "appspot.com", "herokuapp.com", "glitch.me",
  "repl.co", "replit.app", "000webhostapp.com", "weebly.com", "wixsite.com",
  "blogspot.com", "square.site", "godaddysites.com", "webflow.io", "framer.app",
  "s3.amazonaws.com", "amazonaws.com", "storage.googleapis.com", "sites.google.com",
  "ngrok.io", "ngrok-free.app", "duckdns.org", "trycloudflare.com", "surge.sh",
  "onrender.com", "fly.dev", "azurewebsites.net", "web.core.windows.net", "webwave.dev",
  "ipfs.io", "dweb.link", "myshopify.com", "wordpress.com", "jimdosite.com",
  "yolasite.com", "mystrikingly.com", "carrd.co", "notion.site", "my.id", "web.id",
  "gitbook.io", "contaboserver.net", "hostel.town", "wizaweb.com",
];

const BRANDS = {
  paypal: ["paypal.com"],
  apple: ["apple.com", "icloud.com"],
  icloud: ["icloud.com", "apple.com"],
  microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "office.com"],
  office365: ["office.com", "microsoft.com"],
  outlook: ["outlook.com", "live.com", "office.com"],
  amazon: ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"],
  netflix: ["netflix.com"],
  google: ["google.com", "googleapis.com", "googleusercontent.com", "googlevideo.com"],
  gmail: ["google.com"],
  facebook: ["facebook.com"],
  instagram: ["instagram.com"],
  whatsapp: ["whatsapp.com"],
  linkedin: ["linkedin.com"],
  dropbox: ["dropbox.com"],
  docusign: ["docusign.com", "docusign.net"],
  adobe: ["adobe.com"],
  chase: ["chase.com"],
  wellsfargo: ["wellsfargo.com"],
  bankofamerica: ["bankofamerica.com"],
  citibank: ["citibank.com", "citi.com"],
  hsbc: ["hsbc.com", "hsbc.co.uk"],
  sbi: ["sbi.co.in", "onlinesbi.sbi"],
  hdfc: ["hdfcbank.com"],
  icici: ["icicibank.com"],
  paytm: ["paytm.com"],
  steam: ["steampowered.com", "steamcommunity.com"],
  binance: ["binance.com"],
  coinbase: ["coinbase.com"],
  metamask: ["metamask.io"],
  dhl: ["dhl.com"],
  fedex: ["fedex.com"],
  usps: ["usps.com"],
  teams: ["microsoft.com"],
  roblox: ["roblox.com"],
  ebay: ["ebay.com", "ebay.co.uk", "ebay.in"],
  yahoo: ["yahoo.com"],
  telegram: ["telegram.org", "t.me"],
  discord: ["discord.com", "discord.gg", "discordapp.com"],
  twitter: ["twitter.com", "x.com"],
  tiktok: ["tiktok.com"],
  spotify: ["spotify.com"],
  airbnb: ["airbnb.com"],
  flipkart: ["flipkart.com"],
  phonepe: ["phonepe.com"],
  irctc: ["irctc.co.in"],
};

// Brands that genuinely operate many country-code domains (google.co.in, amazon.de...).
// Every other brand must match its explicit list, so lookalikes such as
// roblox.com.bo or paypal.com.ml are not mistaken for the real site.
const CCTLD_BRANDS = new Set(["google", "amazon"]);

const LEET_VARIANTS = [
  { 0: "o", 1: "i", 3: "e", 4: "a", 5: "s", 7: "t" },
  { 0: "o", 1: "l", 3: "e", 4: "a", 5: "s", 7: "t" },
  { 0: "o", 1: "i" },
  { 0: "o", 1: "l" },
];

function deLeet(text, map) {
  return text.replace(/[013457]/g, (d) => map[d] || d);
}

function domainMatches(hostname, domain) {
  return hostname === domain || hostname.endsWith(`.${domain}`);
}

function isOfficialBrandHost(hostname, brand) {
  if (BRANDS[brand].some((domain) => domainMatches(hostname, domain))) return true;
  if (!CCTLD_BRANDS.has(brand) || HIGH_ABUSE_TLDS.has(hostname.split(".").pop())) return false;
  return new RegExp(`(^|\\.)${brand}\\.(com|co\\.[a-z]{2}|com\\.[a-z]{2}|[a-z]{2})$`).test(hostname);
}

function mentionsBrand(text, brand) {
  const trailing = brand.length < 6 ? "([^a-z]|$)" : "";
  return new RegExp(`(^|[^a-z0-9])${brand}${trailing}`).test(text);
}

const SECOND_LEVEL_LABELS = new Set(["co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go", "gob", "nic"]);

// Approximate eTLD+1: "a.b.example.co.uk" -> "example.co.uk".
function registrableDomain(hostname) {
  const labels = hostname.split(".");
  if (labels.length >= 3 && labels[labels.length - 1].length === 2 && SECOND_LEVEL_LABELS.has(labels[labels.length - 2])) {
    return labels.slice(-3).join(".");
  }
  return labels.slice(-2).join(".");
}

function isOneSubstitutionAway(a, b) {
  if (a.length !== b.length || a === b) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) diff += 1;
    if (diff > 1) return false;
  }
  return true;
}

// The site's own name is a brand (roblox.com.bo, paypal.ml) or a one-letter
// typo of one (robiox.com.tw), on a domain the brand does not own.
function findLookalikeBrand(hostname) {
  const siteLabel = registrableDomain(hostname).split(".")[0];
  const tokens = hostname.split(/[.-]/).filter(Boolean);
  return Object.keys(BRANDS).find((brand) => {
    if (brand.length < 5 || isOfficialBrandHost(hostname, brand)) return false;
    if (siteLabel === brand) return true;
    return brand.length >= 6 && tokens.some((token) => isOneSubstitutionAway(token, brand));
  });
}

const DOMAIN_LURE_WORDS = [
  "security", "secure", "verify", "verification", "validate", "update", "confirm",
  "account", "login", "logon", "signin", "signon", "password", "auth", "unlock",
  "suspend", "recover", "reset", "alert", "billing", "invoice", "payment", "refund",
  "wallet", "banking", "bank", "kyc", "otp", "support", "helpdesk", "reward", "prize", "claim",
].sort((a, b) => b.length - a.length);

// Distinct lure words in a site label; longest first, and each match is
// consumed so "banking" is not also counted as "bank".
function findDomainLureWords(siteLabel) {
  let rest = siteLabel;
  const found = [];
  for (const word of DOMAIN_LURE_WORDS) {
    if (rest.includes(word)) {
      found.push(word);
      rest = rest.split(word).join("|");
    }
  }
  return found;
}

// Domains named after an attack (malicious-site.com, fake-bank.net). Real
// security vendors use the same words, so their domains are exempt.
const THREAT_WORDS = [
  "malicious", "malware", "phish", "scam", "fraud", "fake", "trojan",
  "ransom", "spyware", "keylog", "stealer", "spoof", "exploit", "hacked",
];
const KNOWN_SECURITY_SITES = new Set([
  "malwarebytes.com", "malwarebytes.org", "phishtank.com", "phishtank.org", "phishing.org",
  "scamadviser.com", "scamwatch.gov.au", "scamdetector.com", "fakespot.com",
  "exploit-db.com", "virustotal.com", "spoofcard.com", "phishlabs.com", "antiphishing.org",
  "malware-traffic-analysis.net", "fraud.org", "ransomware.org",
]);

function findThreatWords(siteDomain) {
  if (KNOWN_SECURITY_SITES.has(siteDomain)) return [];
  const label = siteDomain.split(".")[0];
  return THREAT_WORDS.filter((word) => label.includes(word));
}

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

  features.urlLength = fullUrl.length;
  if (fullUrl.length > 75) {
    score += 10;
    reasons.push("URL is unusually long");
  }

  features.hasIpHost = isIpHost;
  if (isIpHost) {
    score += 25;
    reasons.push("URL uses a raw IP address instead of a domain name");
  }

  features.hasAtSymbol = fullUrl.includes("@");
  if (features.hasAtSymbol) {
    score += 20;
    reasons.push('URL contains an "@" symbol, which can hide the real destination');
  }

  const hyphenCount = countOccurrences(hostname, "-");
  features.hyphenCount = hyphenCount;
  if (hyphenCount >= 2) {
    score += 15;
    reasons.push(`Domain contains ${hyphenCount} hyphens, a common spoofing pattern`);
  }

  const subdomainCount = Math.max(0, labels.length - 2);
  features.subdomainCount = subdomainCount;
  if (subdomainCount >= 3) {
    score += 15;
    reasons.push("Domain has an excessive number of subdomains");
  }

  features.isHttps = urlObject.protocol === "https:";
  if (!features.isHttps) {
    score += 15;
    reasons.push("Connection is not encrypted (no HTTPS)");
  }

  const port = urlObject.port ? Number(urlObject.port) : features.isHttps ? 443 : 80;
  features.port = port;
  features.hasNonStandardPort = ![80, 443].includes(port);
  if (features.hasNonStandardPort) {
    score += 10;
    reasons.push(`URL uses a non-standard port (${port})`);
  }

  features.isPunycode = labels.some((label) => label.startsWith("xn--"));
  if (features.isPunycode) {
    score += 20;
    reasons.push("Domain uses punycode encoding, often used to imitate other brands");
  }

  features.isShortener = KNOWN_SHORTENERS.has(hostname);
  if (features.isShortener) {
    score += 20;
    reasons.push("URL was created with a link-shortening service, hiding the real destination");
  }

  const lowerUrl = fullUrl.toLowerCase();
  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => lowerUrl.includes(kw));
  features.suspiciousKeywordCount = matchedKeywords.length;
  if (matchedKeywords.length > 0) {
    score += Math.min(20, matchedKeywords.length * 7);
    reasons.push(`URL contains credential-lure keywords: ${matchedKeywords.slice(0, 3).join(", ")}`);
  }

  features.tld = tld;
  features.isHighAbuseTld = HIGH_ABUSE_TLDS.has(tld);
  if (features.isHighAbuseTld) {
    score += 15;
    reasons.push(`.${tld} is a top-level domain frequently associated with abuse`);
  }

  const specialCharCount = (fullUrl.match(/[^a-zA-Z0-9:/.\-_?&=%]/g) || []).length;
  features.specialCharCount = specialCharCount;
  if (specialCharCount > 3) {
    score += 10;
    reasons.push("URL contains an unusual number of special characters");
  }

  const digitCount = (hostname.match(/[0-9]/g) || []).length;
  const digitRatio = hostname.length > 0 ? digitCount / hostname.length : 0;
  features.hostDigitRatio = Number(digitRatio.toFixed(2));
  if (digitRatio >= 0.2) {
    score += 10;
    reasons.push("Domain has an unusually high proportion of digits");
  }

  features.isFreeHosting = FREE_HOSTING_SUFFIXES.some((suffix) => domainMatches(hostname, suffix));
  if (features.isFreeHosting) {
    score += 20;
    reasons.push("Site is hosted on a free hosting/subdomain service often abused for phishing");
  }

  const lowerHost = hostname.toLowerCase();
  const lowerPath = (urlObject.pathname + urlObject.search).toLowerCase();
  const brandDomainInPath = Object.keys(BRANDS).find(
    (brand) =>
      !isOfficialBrandHost(lowerHost, brand) &&
      new RegExp(`(^|/|www[.\\-_])${brand}[.\\-_](com|net|org|co)([/.\\-_?]|$)`).test(lowerPath)
  );
  const leetBrand = Object.keys(BRANDS).find(
    (brand) =>
      brand.length >= 4 &&
      !isOfficialBrandHost(lowerHost, brand) &&
      !mentionsBrand(lowerHost, brand) &&
      LEET_VARIANTS.some((map) => mentionsBrand(deLeet(lowerHost, map), brand))
  );
  const lookalikeBrand = isIpHost ? null : findLookalikeBrand(lowerHost);
  features.lookalikeBrand = lookalikeBrand || null;
  if (lookalikeBrand) {
    score += 45;
    reasons.push(`Domain is a look-alike of "${lookalikeBrand}" (not the brand's official site)`);
  }
  features.leetBrand = leetBrand || null;
  features.brandDomainInPath = brandDomainInPath || null;
  if (leetBrand) {
    score += 40;
    reasons.push(`Domain imitates "${leetBrand}" using look-alike digits (e.g. 0 for o, 1 for i)`);
  }
  if (brandDomainInPath) {
    score += 30;
    reasons.push(`URL path contains the domain of "${brandDomainInPath}" to look like the real site`);
  }

  const impersonated = Object.keys(BRANDS).find((brand) => {
    if (brand.length < 4 || isOfficialBrandHost(lowerHost, brand)) return false;
    return mentionsBrand(lowerHost, brand) || (features.isFreeHosting && mentionsBrand(lowerPath, brand));
  });
  features.impersonatedBrand = impersonated || null;
  features.isOfficialBrandDomain = Object.keys(BRANDS).some(
    (brand) => brand.length >= 4 && isOfficialBrandHost(lowerHost, brand)
  );
  features.impersonationWithLure =
    Boolean(impersonated) &&
    (matchedKeywords.length > 0 || features.isHighAbuseTld || features.isFreeHosting || hyphenCount >= 1);
  if (impersonated) {
    score += features.isFreeHosting ? 50 : 35;
    reasons.push(`URL references the brand "${impersonated}" but is not hosted on its official domain`);
  }

  // A site name built from two or more lure words (security-update.com,
  // secureloginverify.net) is a classic phishing pattern. Only the registrable
  // name counts, so accounts.google.com or update.microsoft.com are unaffected.
  const lureWords = features.isOfficialBrandDomain ? [] : findDomainLureWords(registrableDomain(lowerHost).split(".")[0]);
  features.lureDomain = lureWords.length >= 2 ? lureWords : null;
  if (features.lureDomain) {
    score += 35;
    reasons.push(`Domain name is made of credential-lure words (${lureWords.join(" + ")}), a common phishing pattern`);
  }

  const threatWords = features.isOfficialBrandDomain ? [] : findThreatWords(registrableDomain(lowerHost));
  features.threatDomain = threatWords.length > 0 ? threatWords : null;
  if (features.threatDomain) {
    score += 35;
    reasons.push(`Domain name contains threat-related words (${threatWords.join(", ")})`);
  }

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
      { label: "Free Hosting", value: features.isFreeHosting ? "Yes" : "No", flagged: features.isFreeHosting },
      { label: "Brand Impersonation", value: impersonated ? impersonated : "None", flagged: Boolean(impersonated) },
      { label: "Lure-Word Domain", value: features.lureDomain ? features.lureDomain.join(" + ") : "No", flagged: Boolean(features.lureDomain) },
      { label: "Threat Words in Domain", value: features.threatDomain ? features.threatDomain.join(", ") : "None", flagged: Boolean(features.threatDomain) },
      { label: "TLD Reputation", value: features.isHighAbuseTld ? `High-risk (.${tld})` : "Normal", flagged: features.isHighAbuseTld },
    ],
  };
}

module.exports = { analyzeUrl };
