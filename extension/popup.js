// Reuses the existing Node.js backend's POST /api/scan (which itself calls
// the Python ML service and the URL/domain/content analysis pipeline) — no
// scanning/scoring logic is duplicated here, this file only calls the API
// and renders whatever it returns.
const API_BASE_URL = "http://localhost:4500";
const REQUEST_TIMEOUT_MS = 25000; // a bit above the backend's own 20s request timeout

const currentUrlElement = document.getElementById("currentUrl");
const analyzeButton = document.getElementById("analyzeBtn");
const statusElement = document.getElementById("status");

const resultCard = document.getElementById("resultCard");
const resultIcon = document.getElementById("resultIcon");
const resultTitle = document.getElementById("resultTitle");
const resultMessage = document.getElementById("resultMessage");
const riskScoreEl = document.getElementById("riskScore");
const riskLevelEl = document.getElementById("riskLevel");
const confidenceEl = document.getElementById("confidence");
const recommendationEl = document.getElementById("recommendation");
const reasonsSection = document.getElementById("reasonsSection");
const reasonsList = document.getElementById("reasonsList");

const errorCard = document.getElementById("errorCard");
const errorMessageEl = document.getElementById("errorMessage");

let currentUrl = "";

// Get current website
chrome.tabs.query(
  {
    active: true,
    currentWindow: true,
  },
  function (tabs) {
    if (!tabs || !tabs.length || !tabs[0].url) {
      currentUrlElement.textContent = "Unable to detect website";
      return;
    }

    currentUrl = tabs[0].url;

    try {
      const url = new URL(currentUrl);
      currentUrlElement.textContent = url.hostname;
    } catch {
      currentUrlElement.textContent = currentUrl;
    }

    // Internal browser pages (chrome://, chrome-extension://, about:, etc.)
    // can't be scanned — the backend only accepts http/https URLs anyway.
    if (!/^https?:\/\//i.test(currentUrl)) {
      analyzeButton.disabled = true;
      statusElement.textContent = "This page can't be scanned";
    }
  }
);

function hideResultViews() {
  resultCard.classList.add("hidden");
  errorCard.classList.add("hidden");
  reasonsSection.classList.add("hidden");
  reasonsList.innerHTML = "";
}

function showError(message) {
  hideResultViews();
  errorCard.classList.remove("hidden");
  errorMessageEl.textContent = message;
}

function showResult(data) {
  hideResultViews();
  resultCard.classList.remove("hidden");

  const isSafe = data.prediction === "legitimate";
  resultCard.className = `result-card ${isSafe ? "safe" : "phishing"}`;

  resultIcon.textContent = isSafe ? "🟢" : "🔴";
  resultTitle.textContent = isSafe ? "SAFE WEBSITE" : "PHISHING DETECTED";
  resultMessage.textContent = isSafe
    ? "No major phishing indicators detected."
    : "This website appears suspicious. Avoid entering sensitive information.";

  riskScoreEl.textContent = `${data.riskScore}/100`;
  confidenceEl.textContent = `${data.confidence}%`;

  const riskLevel = (data.riskLevel || "").toUpperCase();
  riskLevelEl.textContent = riskLevel || "--";
  riskLevelEl.className = `risk-level-badge level-${riskLevel.toLowerCase()}`;

  recommendationEl.textContent = data.recommendation || "";

  const reasons = Array.isArray(data.suspiciousFactors) ? data.suspiciousFactors : [];
  if (reasons.length > 0) {
    reasonsSection.classList.remove("hidden");
    reasons.slice(0, 6).forEach((reason) => {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsList.appendChild(li);
    });
  }
}

async function analyzeWebsite() {
  if (!currentUrl) {
    statusElement.textContent = "Unable to detect website";
    return;
  }

  statusElement.textContent = "Analyzing website...";
  analyzeButton.disabled = true;
  hideResultViews();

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
      // non-JSON response (e.g. a proxy error page) — body stays null
    }

    if (!response.ok || !body || body.success !== true) {
      const message = body?.error?.message || `Scan failed (HTTP ${response.status}).`;
      showError(message);
      statusElement.textContent = "Scan failed";
      return;
    }

    showResult(body.data);
    statusElement.textContent = "Analysis complete";
  } catch (err) {
    if (err && err.name === "AbortError") {
      showError("The scan took too long and was cancelled. Please try again.");
      statusElement.textContent = "Scan timed out";
    } else {
      showError(
        "Could not reach the PhishCatcher backend. Make sure it's running on http://localhost:4500."
      );
      statusElement.textContent = "Backend unavailable";
    }
  } finally {
    clearTimeout(timeoutId);
    analyzeButton.disabled = false;
  }
}

analyzeButton.addEventListener("click", analyzeWebsite);
