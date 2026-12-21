const API_BASE_URL = PHISHCATCHER_CONFIG.API_BASE_URL.replace(/\/+$/, "");
const WEBSITE_URL = PHISHCATCHER_CONFIG.WEBSITE_URL.replace(/\/+$/, "");
const REQUEST_TIMEOUT_MS = 25000;

// Detection-detail labels returned by the backend (Backend/src/services/analysis/*),
// in display order. Rows the response doesn't contain are skipped.
const INDICATORS = [
  { section: "urlAnalysis", label: "HTTPS" },
  { section: "urlAnalysis", label: "IP Address as Host" },
  { section: "urlAnalysis", label: "Suspicious Keywords" },
  { section: "urlAnalysis", label: "URL Shortener" },
  { section: "urlAnalysis", label: "Punycode / IDN" },
  { section: "urlAnalysis", label: "Brand Impersonation" },
  { section: "domainAnalysis", label: "Domain Age" },
];

const $ = (id) => document.getElementById(id);
const currentHostEl = $("currentHost");
const currentUrlEl = $("currentUrl");
const analyzeButton = $("analyzeBtn");
const analyzeLabel = $("analyzeLabel");
const analyzeSpinner = $("analyzeSpinner");
const statusEl = $("status");
const verdictEl = $("verdict");
const verdictIcon = $("verdictIcon");
const verdictTitle = $("verdictTitle");
const verdictMessage = $("verdictMessage");
const indicatorsEl = $("indicators");
const indicatorList = $("indicatorList");
const reasonsSection = $("reasonsSection");
const reasonsList = $("reasonsList");
const fullAnalysisBtn = $("fullAnalysisBtn");
const errorCard = $("errorCard");
const errorMessageEl = $("errorMessage");

let currentUrl = "";

function setButton(state) {
  analyzeButton.disabled = state === "loading" || state === "unsupported";
  analyzeSpinner.classList.toggle("hidden", state !== "loading");
  analyzeLabel.textContent =
    state === "loading" ? "Scanning..." : state === "done" ? "🔄 Rescan Website" : "🔍 Scan Website";
}

function clearResult() {
  verdictEl.classList.add("hidden");
  indicatorsEl.classList.add("hidden");
  reasonsSection.classList.add("hidden");
  fullAnalysisBtn.classList.add("hidden");
  errorCard.classList.add("hidden");
  indicatorList.replaceChildren();
  reasonsList.replaceChildren();
}

function showError(message) {
  clearResult();
  errorMessageEl.textContent = message;
  errorCard.classList.remove("hidden");
}

function findDetail(data, section, label) {
  const s = data[section];
  if (!s || s.available === false || !Array.isArray(s.details)) return null;
  return s.details.find((d) => d.label === label) || null;
}

function renderIndicators(data) {
  const rows = INDICATORS.map(({ section, label }) => ({ label, detail: findDetail(data, section, label) }))
    .filter((row) => row.detail);
  if (rows.length === 0) return;

  for (const { label, detail } of rows) {
    const unknown = !detail.value || detail.value === "Unknown";
    const state = unknown ? "unknown" : detail.flagged ? "flagged" : "ok";
    const row = document.createElement("div");
    row.className = `indicator ${state}`;
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = `${unknown ? "Unknown" : detail.value} ${state === "flagged" ? "✕" : state === "ok" ? "✓" : "–"}`;
    row.append(dt, dd);
    indicatorList.appendChild(row);
  }
  indicatorsEl.classList.remove("hidden");
}

function showResult(data) {
  clearResult();
  const isPhishing = data.prediction === "phishing";

  verdictEl.className = `verdict ${isPhishing ? "phishing" : "legitimate"}`;
  verdictIcon.textContent = isPhishing ? "⛔" : "✅";
  verdictTitle.textContent = isPhishing ? "PHISHING WEBSITE" : "LEGITIMATE WEBSITE";
  verdictMessage.textContent = isPhishing
    ? "Do not enter passwords, payment or personal details here."
    : "No significant phishing indicators were found.";

  renderIndicators(data);

  const reasons = Array.isArray(data.suspiciousFactors) ? data.suspiciousFactors : [];
  if (reasons.length > 0) {
    reasons.slice(0, 4).forEach((reason) => {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsList.appendChild(li);
    });
    reasonsSection.classList.remove("hidden");
  }

  fullAnalysisBtn.classList.remove("hidden");
}

async function analyzeWebsite() {
  if (!currentUrl) {
    statusEl.textContent = "Unable to detect website";
    return;
  }

  setButton("loading");
  statusEl.textContent = "Analyzing website...";
  clearResult();

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(`${API_BASE_URL}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: currentUrl }),
      signal: controller.signal,
    });

    let body = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }

    if (!response.ok || !body || body.success !== true || !body.data) {
      showError(body?.error?.message || `Scan failed (HTTP ${response.status}).`);
      statusEl.textContent = "Scan failed — try again";
      setButton("idle");
      return;
    }

    showResult(body.data);
    statusEl.textContent = "Analysis complete";
    setButton("done");
  } catch (err) {
    if (err && err.name === "AbortError") {
      showError("The scan took too long and was cancelled. Please try again.");
      statusEl.textContent = "Scan timed out";
    } else {
      showError("Could not reach the PhishCatcher server. Check your internet connection and try again.");
      statusEl.textContent = "Server unavailable";
    }
    setButton("idle");
  } finally {
    clearTimeout(timeoutId);
  }
}

function openFullAnalysis() {
  if (!currentUrl) return;
  chrome.tabs.create({ url: `${WEBSITE_URL}/scanner?url=${encodeURIComponent(currentUrl)}` });
}

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const tabUrl = tabs && tabs[0] && tabs[0].url;
  if (!tabUrl) {
    currentHostEl.textContent = "Unable to detect website";
    setButton("unsupported");
    statusEl.textContent = "This page can't be scanned";
    return;
  }

  currentUrl = tabUrl;
  try {
    currentHostEl.textContent = new URL(tabUrl).hostname || tabUrl;
  } catch {
    currentHostEl.textContent = tabUrl;
  }
  currentUrlEl.textContent = tabUrl;

  if (!/^https?:\/\//i.test(tabUrl)) {
    currentUrl = "";
    setButton("unsupported");
    statusEl.textContent = "Browser and internal pages can't be scanned";
  }
});

analyzeButton.addEventListener("click", analyzeWebsite);
fullAnalysisBtn.addEventListener("click", openFullAnalysis);
