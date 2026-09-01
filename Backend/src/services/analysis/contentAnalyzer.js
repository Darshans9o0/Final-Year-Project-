const cheerio = require("cheerio");
const { safeFetch } = require("../../utils/ssrfGuard");
const logger = require("../../utils/logger");

const LOGIN_KEYWORDS = ["password", "login", "signin", "sign in", "log in", "account verification"];

async function analyzeContent(urlObject, hostname) {
  let fetched;
  try {
    fetched = await safeFetch(urlObject.toString());
  } catch (err) {
    logger.debug(`Content fetch skipped for ${hostname}: ${err.message}`);
    return {
      available: false,
      reason: err.message,
      score: 0,
      safe: true,
      reasons: [],
      features: {},
      details: [{ label: "Page Fetch", value: "Unavailable", flagged: false }],
    };
  }

  const contentType = fetched.headers["content-type"] || "";
  if (!contentType.includes("html") && fetched.body.trim().length > 0 && !/^\s*</.test(fetched.body)) {
    return {
      available: false,
      reason: "Response was not HTML content.",
      score: 0,
      safe: true,
      reasons: [],
      features: { contentType },
      details: [{ label: "Page Fetch", value: "Non-HTML response", flagged: false }],
    };
  }

  const $ = cheerio.load(fetched.body);
  const reasons = [];
  const features = {};
  let score = 0;

  const passwordFieldCount = $('input[type="password"]').length;
  features.passwordFieldCount = passwordFieldCount;
  features.hasLoginForm = passwordFieldCount > 0;

  const externalFormActions = [];
  $("form").each((_, el) => {
    const action = $(el).attr("action");
    if (!action) return;
    try {
      const actionUrl = new URL(action, fetched.finalUrl);
      if (actionUrl.hostname && actionUrl.hostname !== hostname) {
        externalFormActions.push(actionUrl.hostname);
      }
    } catch {
    }
  });
  features.externalFormActionCount = externalFormActions.length;
  if (features.hasLoginForm && externalFormActions.length > 0) {
    score += 35;
    reasons.push(`Login form submits to a different domain (${externalFormActions[0]})`);
  }

  const iframes = $("iframe");
  features.iframeCount = iframes.length;
  let hiddenIframeCount = 0;
  iframes.each((_, el) => {
    const style = ($(el).attr("style") || "").replace(/\s/g, "");
    const width = $(el).attr("width");
    const height = $(el).attr("height");
    if (style.includes("display:none") || width === "0" || height === "0") hiddenIframeCount += 1;
  });
  features.hiddenIframeCount = hiddenIframeCount;
  if (hiddenIframeCount > 0) {
    score += 20;
    reasons.push("Page contains hidden iframes");
  }

  const hasFavicon = $('link[rel*="icon"]').length > 0;
  features.hasFavicon = hasFavicon;

  const scripts = $("script[src]");
  let externalScriptCount = 0;
  scripts.each((_, el) => {
    const src = $(el).attr("src");
    try {
      const scriptUrl = new URL(src, fetched.finalUrl);
      if (scriptUrl.hostname !== hostname) externalScriptCount += 1;
    } catch {
    }
  });
  features.externalScriptCount = externalScriptCount;

  const metaRefresh = $('meta[http-equiv="refresh" i]').length > 0;
  features.hasMetaRefresh = metaRefresh;
  if (metaRefresh) {
    score += 10;
    reasons.push("Page uses an immediate meta-refresh redirect");
  }

  const title = $("title").first().text().trim();
  const bodyTextSample = $("body").text().slice(0, 5000).toLowerCase();
  const matchedLoginKeywords = LOGIN_KEYWORDS.filter((kw) => bodyTextSample.includes(kw));
  features.loginKeywordMatches = matchedLoginKeywords.length;
  features.title = title || null;
  if (features.hasLoginForm && matchedLoginKeywords.length > 0) {
    score += 10;
    reasons.push("Page presents a login form alongside credential-related text");
  }

  features.redirectCount = fetched.redirectCount;
  if (fetched.redirectCount >= 2) {
    score += 10;
    reasons.push(`Page was reached after ${fetched.redirectCount} redirects`);
  }

  score = Math.max(0, Math.min(100, score));

  return {
    available: true,
    score,
    safe: score < 40,
    reasons,
    features,
    details: [
      { label: "Page Title", value: title || "None" },
      { label: "Login Form Present", value: features.hasLoginForm ? "Yes" : "No" },
      {
        label: "Form Submits Externally",
        value: externalFormActions.length > 0 ? externalFormActions[0] : "No",
        flagged: features.hasLoginForm && externalFormActions.length > 0,
      },
      { label: "Hidden iFrames", value: String(hiddenIframeCount), flagged: hiddenIframeCount > 0 },
      { label: "Favicon", value: hasFavicon ? "Present" : "Missing" },
      { label: "Meta Refresh Redirect", value: metaRefresh ? "Yes" : "No", flagged: metaRefresh },
      { label: "Redirects Followed", value: String(fetched.redirectCount), flagged: fetched.redirectCount >= 2 },
    ],
  };
}

module.exports = { analyzeContent };
