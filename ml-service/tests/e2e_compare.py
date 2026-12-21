"""End-to-end comparison through the Node backend's POST /api/scan.

  venv\\Scripts\\python.exe tests\\e2e_compare.py http://localhost:4502=v1 http://localhost:4501=v2

Uses the same seeded sample for every backend: the known-legitimate list from
test_regression.py, 80 Hacker News links and 80 OpenPhish URLs (external sets
that were excluded from training). Writes tests/e2e_report.json.
"""
import json
import random
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tests.test_regression import REAL_LEGITIMATE  # noqa: E402

SAMPLE = 80


def load_sample():
    rng = random.Random(42)
    phish = [l.strip() for l in (ROOT / "data/external/openphish_feed_20261028.txt").read_text(encoding="utf-8").splitlines() if l.strip()]
    import csv
    with open(ROOT / "data/external/hn_links_20261028.csv", encoding="utf-8") as f:
        hn = [row["url"] for row in csv.DictReader(f)]
    return (
        [(u, 0, "known_legit") for u in REAL_LEGITIMATE]
        + [(u, 0, "hackernews") for u in rng.sample(hn, SAMPLE)]
        + [(u, 1, "openphish") for u in rng.sample(phish, SAMPLE)]
    )


def scan(base, url):
    req = urllib.request.Request(
        f"{base}/api/scan", data=json.dumps({"url": url}).encode(),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            d = json.load(r)["data"]
        return {"prediction": d["prediction"], "riskScore": d["riskScore"],
                "ml": d["mlModel"]["probabilityPhishing"], "mlFallback": d["mlModel"]["isFallback"]}
    except Exception as exc:
        try:
            body = exc.read().decode()[:200]
        except Exception:
            body = str(exc)
        return {"error": body}


def summarize(rows):
    out = {}
    for group in ["known_legit", "hackernews", "openphish"]:
        g = [r for r in rows if r["group"] == group and "error" not in r["result"]]
        errors = sum(1 for r in rows if r["group"] == group and "error" in r["result"])
        flagged = sum(1 for r in g if r["result"]["prediction"] == "phishing")
        key = "recall" if group == "openphish" else "false_positive_rate"
        out[group] = {"n": len(g), "errors": errors, "flagged_phishing": flagged,
                      key: round(flagged / max(1, len(g)), 3)}
    return out


def main():
    targets = [arg.split("=", 1) for arg in sys.argv[1:]]
    sample = load_sample()
    report = {}
    for base, name in targets:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda item: scan(base, item[0]), sample))
        rows = [{"url": u, "label": y, "group": g, "result": r} for (u, y, g), r in zip(sample, results)]
        report[name] = {"summary": summarize(rows), "rows": rows}
        print(name, json.dumps(report[name]["summary"]))
        for r in rows:
            if r["group"] == "known_legit":
                print(f"   {r['result'].get('prediction', 'ERR'):<10} {r['result'].get('riskScore', '-'):>3}  {r['url']}")
    (Path(__file__).parent / "e2e_report.json").write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
