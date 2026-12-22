// Run: npm test   (node:test, no extra dependencies; needs no DB / ML service)
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");

process.env.JWT_SECRET = process.env.JWT_SECRET || "test-secret";
process.env.CORS_ORIGIN = "https://phishcatcher.example";
process.env.MONGODB_URI = "";

const { analyzeUrl } = require("../src/services/analysis/urlAnalyzer");
const { calculateRisk } = require("../src/utils/riskEngine");
const { validateRegistration, validateLogin } = require("../src/utils/validateAuth");
const app = require("../src/app");

const ml = (probability) => ({ probability, isFallback: false });
const section = (score, features = {}) => ({ score, available: true, features });

test("official brand domains are not flagged as impersonation", () => {
  for (const url of ["https://www.paypal.com/in/signin", "https://www.google.co.in/", "https://www.roblox.com/login"]) {
    const r = analyzeUrl(new URL(url));
    assert.equal(r.features.impersonatedBrand, null, url);
    assert.equal(r.features.lookalikeBrand, null, url);
    assert.equal(r.features.isOfficialBrandDomain, true, url);
  }
});

test("look-alike, leetspeak and path-spoofed brand URLs are detected", () => {
  assert.equal(analyzeUrl(new URL("http://roblox.com.bo/users/1")).features.lookalikeBrand, "roblox");
  assert.equal(analyzeUrl(new URL("http://www.robiox.com.tw/login")).features.lookalikeBrand, "roblox");
  assert.equal(analyzeUrl(new URL("https://www.0ff1ce365.com/")).features.leetBrand, "office365");
  assert.equal(analyzeUrl(new URL("https://hameem.net/adobe.com/index.html")).features.brandDomainInPath, "adobe");
});

test("brand names inside unrelated words are not impersonation", () => {
  for (const url of ["https://9to5google.com/2026/x", "https://pineapple.com/", "https://stackoverflow.com/q/1/how-to-use-paypal.com-api"]) {
    const f = analyzeUrl(new URL(url)).features;
    assert.equal(f.impersonatedBrand, null, url);
    assert.equal(f.brandDomainInPath, null, url);
  }
});

test("risk engine: lookalike floor makes the verdict phishing even with a low ML score", () => {
  const url = analyzeUrl(new URL("http://roblox.com.bo/users/1"));
  const r = calculateRisk({ mlResult: ml(0.1), urlAnalysis: url, domainAnalysis: section(0), contentAnalysis: section(0) });
  assert.equal(r.prediction, "phishing");
  assert.ok(r.riskScore >= 65);
});

test("risk engine: official brand domain with clean heuristics stays legitimate despite a high ML score", () => {
  const url = analyzeUrl(new URL("https://www.paypal.com/in/signin"));
  const r = calculateRisk({ mlResult: ml(0.9), urlAnalysis: url, domainAnalysis: section(0), contentAnalysis: section(0) });
  assert.equal(r.prediction, "legitimate");
});

test("risk engine: unavailable sections do not dilute the heuristic score", () => {
  const unavailable = { score: 0, available: false, features: {} };
  const r = calculateRisk({ mlResult: ml(0.6), urlAnalysis: section(80), domainAnalysis: unavailable, contentAnalysis: unavailable });
  assert.equal(r.prediction, "phishing");
});

test("risk engine: ML fallback uses heuristics only", () => {
  const r = calculateRisk({
    mlResult: { probability: 1, isFallback: true },
    urlAnalysis: section(0), domainAnalysis: section(0), contentAnalysis: section(0),
  });
  assert.equal(r.riskScore, 0);
});

test("auth validation", () => {
  assert.throws(() => validateRegistration({ email: "bad", password: "longenough" }), /valid email/);
  assert.throws(() => validateRegistration({ email: "a@b.co", password: "short" }), /at least 8/);
  assert.deepEqual(validateRegistration({ email: " A@B.co ", password: "longenough" }).email, "a@b.co");
  assert.throws(() => validateLogin({ email: "a@b.co" }), /Password is required/);
});

async function withServer(fn) {
  const server = app.listen(0);
  await new Promise((resolve) => server.once("listening", resolve));
  try {
    await fn(`http://127.0.0.1:${server.address().port}`);
  } finally {
    server.close();
  }
}

test("health endpoint reports database status", async () => {
  await withServer(async (base) => {
    const res = await fetch(`${base}/api/health`);
    const body = await res.json();
    assert.equal(res.status, 200);
    assert.equal(body.data.status, "ok");
    assert.equal(body.data.database, "disconnected");
  });
});

test("CORS: allows configured site and extensions, rejects other origins", async () => {
  await withServer(async (base) => {
    const origin = async (o) => (await fetch(`${base}/api/health`, { headers: { Origin: o } })).headers.get("access-control-allow-origin");
    assert.equal(await origin("https://phishcatcher.example"), "https://phishcatcher.example");
    assert.equal(await origin("chrome-extension://abcdefghijklmnop"), "chrome-extension://abcdefghijklmnop");
    assert.equal(await origin("https://evil.example"), null);
  });
});

test("auth and history routes return 503 without a database, unknown routes 404", async () => {
  await withServer(async (base) => {
    const login = await fetch(`${base}/api/auth/login`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: "a@b.co", password: "x" }),
    });
    assert.equal(login.status, 503);
    assert.equal((await fetch(`${base}/api/scan/history`)).status, 503);
    assert.equal((await fetch(`${base}/api/nope`)).status, 404);
  });
});

const postScan = (base, url) =>
  fetch(`${base}/api/scan`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }) });

test("scan rejects invalid URLs before any analysis", async () => {
  await withServer(async (base) => {
    for (const url of ["", "javascript:alert(1)", "ftp://example.com/file", "ewrtgtethhhty56233", "hello world", "abc.123", "http://999.1.1.1/",
      "12345", "0x7f000001", "http://2130706433", "mailto:a@b.com", "tel:123", "data:text/html,hi", "http://0.0.0.0", "localhost"]) {
      const res = await postScan(base, url);
      assert.ok(res.status >= 400 && res.status < 500, `${url} -> ${res.status}`);
    }
  });
});

test("SSRF guard: internal hosts are never fetched", async () => {
  await withServer(async (base) => {
    for (const url of ["http://localhost/admin", "http://127.0.0.1:8001/health", "http://169.254.169.254/latest/meta-data/"]) {
      const res = await postScan(base, url);
      if (res.status !== 200) continue;
      const { data } = await res.json();
      assert.equal(data.contentAnalysis.available, false, `${url} content was fetched`);
    }
  });
});

test("production config refuses to start without JWT_SECRET", () => {
  const result = spawnSync(process.execPath, ["-e", "require('./src/config')"], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, NODE_ENV: "production", JWT_SECRET: "", DOTENV_CONFIG_PATH: "/nonexistent" },
    encoding: "utf8",
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /JWT_SECRET must be set in production/);
});

test("lure-word domains are flagged; lure words in subdomains of real sites are not", () => {
  const { analyzeUrl } = require("../src/services/analysis/urlAnalyzer");
  for (const url of ["https://security-update.com", "https://securebankinglogin.com", "https://verify-account-now.net"]) {
    assert.ok(analyzeUrl(new URL(url)).features.lureDomain, `${url} should be a lure domain`);
  }
  for (const url of ["https://accounts.google.com/signin", "https://update.microsoft.com", "https://netbanking.hdfcbank.com", "https://www.bankofamerica.com"]) {
    assert.equal(analyzeUrl(new URL(url)).features.lureDomain, null, `${url} should not be a lure domain`);
  }
});

test("threat-word domains are flagged; known security sites are not", () => {
  const { analyzeUrl } = require("../src/services/analysis/urlAnalyzer");
  for (const url of ["http://malicious-site.com", "https://fake-bank.net", "https://free-scam-offer.com"]) {
    assert.ok(analyzeUrl(new URL(url)).features.threatDomain, `${url} should be a threat domain`);
  }
  for (const url of ["https://www.malwarebytes.com", "https://phishtank.org", "https://www.virustotal.com", "https://www.exploit-db.com"]) {
    assert.equal(analyzeUrl(new URL(url)).features.threatDomain, null, `${url} should not be a threat domain`);
  }
});
