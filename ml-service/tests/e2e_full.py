"""Full end-to-end demo-readiness test through POST /api/scan.

  venv\\Scripts\\python.exe tests\\e2e_full.py [http://localhost:4501]

Groups: demo phishing URLs, demo/popular legitimate sites, every URL in the
OpenPhish snapshot, and 300 Hacker News links. Writes tests/e2e_full_report.json.
"""
import csv
import json
import random
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DEMO_PHISHING = [
    "http://paypal-login-verify-account.secure-update.xyz/signin/webscr?cmd=login",
    "http://secure-bankofamerica.com.account-verify.tk/login",
    "http://microsoft-office365-signin.verify-user-account.ml/owa/",
    "http://amazon-security-alert.online/update-billing",
    "http://192.168.10.5/apple-id/verify/login.php",
    "http://xn--pple-43d.com/login",
    "https://paypal.com.ml/signin",
    "https://www.0ff1ce365.com/",
    "https://amaz0n-login.com/account/verify",
    "https://netflix-billing-update.web.app/login",
    "http://sbi-netbanking-kyc-update.online/login.php",
    "https://hdfc-reward-points.xyz/redeem",
]

POPULAR_LEGITIMATE = [
    "https://www.google.com/", "https://www.google.co.in/", "https://mail.google.com/mail/u/0/",
    "https://accounts.google.com/signin", "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://github.com/login", "https://github.com/anthropics", "https://stackoverflow.com/questions",
    "https://en.wikipedia.org/wiki/Phishing", "https://www.amazon.in/", "https://www.amazon.com/gp/help/customer/display.html",
    "https://www.flipkart.com/account/login", "https://www.paypal.com/in/signin", "https://www.netflix.com/login",
    "https://www.linkedin.com/login", "https://www.facebook.com/", "https://www.instagram.com/accounts/login/",
    "https://web.whatsapp.com/", "https://x.com/home", "https://www.reddit.com/login/",
    "https://login.microsoftonline.com/", "https://outlook.live.com/mail/", "https://www.office.com/",
    "https://www.apple.com/shop/buy-iphone", "https://appleid.apple.com/", "https://www.icloud.com/",
    "https://www.dropbox.com/login", "https://www.adobe.com/", "https://www.onlinesbi.sbi/",
    "https://www.sbi.co.in/", "https://netbanking.hdfcbank.com/netbanking/", "https://www.icicibank.com/",
    "https://paytm.com/", "https://www.phonepe.com/", "https://www.irctc.co.in/nget/train-search",
    "https://www.bbc.co.uk/news", "https://www.nytimes.com/section/technology", "https://timesofindia.indiatimes.com/",
    "https://www.python.org/downloads/", "https://docs.python.org/3/library/argparse.html", "https://react.dev/",
    "https://developer.mozilla.org/en-US/docs/Web/JavaScript", "https://www.npmjs.com/package/express",
    "https://chatgpt.com/", "https://claude.ai/", "https://www.coursera.org/", "https://www.udemy.com/",
    "https://www.zomato.com/", "https://www.swiggy.com/", "https://www.myntra.com/", "https://www.hotstar.com/in",
    "https://open.spotify.com/", "https://discord.com/login", "https://zoom.us/signin", "https://www.canva.com/",
    "https://www.ebay.com/", "https://www.roblox.com/login", "https://store.steampowered.com/login/",
    "https://www.binance.com/en/login", "https://www.coinbase.com/signin",
]

SAMPLE_HN = 300


def scan(base, url):
    req = urllib.request.Request(
        f"{base}/api/scan", data=json.dumps({"url": url}).encode(),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            d = json.load(r)["data"]
        return {"prediction": d["prediction"], "riskScore": d["riskScore"], "riskLevel": d["riskLevel"],
                "ml": d["mlModel"]["probabilityPhishing"], "mlFallback": d["mlModel"]["isFallback"],
                "factors": d["suspiciousFactors"][:4]}
    except Exception as exc:
        try:
            body = exc.read().decode()[:200]
        except Exception:
            body = str(exc)
        return {"error": body}


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:4501"
    phish = [l.strip() for l in (ROOT / "data/external/openphish_feed_20261028.txt").read_text(encoding="utf-8").splitlines() if l.strip()]
    with open(ROOT / "data/external/hn_links_20261028.csv", encoding="utf-8") as f:
        hn = [row["url"] for row in csv.DictReader(f)]
    hn = random.Random(7).sample(hn, SAMPLE_HN)
    sample = ([(u, 1, "demo_phishing") for u in DEMO_PHISHING] + [(u, 0, "popular_legit") for u in POPULAR_LEGITIMATE]
              + [(u, 1, "openphish_all") for u in phish] + [(u, 0, "hackernews") for u in hn])

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda item: scan(base, item[0]), sample))
    rows = [{"url": u, "label": y, "group": g, "result": r} for (u, y, g), r in zip(sample, results)]

    summary = {}
    for group in ["demo_phishing", "popular_legit", "openphish_all", "hackernews"]:
        g = [r for r in rows if r["group"] == group]
        ok = [r for r in g if "error" not in r["result"]]
        wrong = [r for r in ok if (r["result"]["prediction"] == "phishing") != bool(r["label"])]
        summary[group] = {"n": len(g), "errors": len(g) - len(ok), "correct": len(ok) - len(wrong),
                          "accuracy": round((len(ok) - len(wrong)) / max(1, len(ok)), 3),
                          "ml_fallbacks": sum(1 for r in ok if r["result"]["mlFallback"])}
    print(json.dumps(summary, indent=2))
    for r in rows:
        res = r["result"]
        if "error" in res:
            print(f"ERROR   [{r['group']}] {r['url'][:100]} :: {res['error'][:120]}")
        elif (res["prediction"] == "phishing") != bool(r["label"]):
            print(f"WRONG   [{r['group']}] score={res['riskScore']:>3} ml={res['ml']:.2f} {r['url'][:100]}")
    (Path(__file__).parent / "e2e_full_report.json").write_text(json.dumps({"summary": summary, "rows": rows}, indent=2))


if __name__ == "__main__":
    main()
