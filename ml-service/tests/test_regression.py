"""Regression tests for the deployed model.

Run:  venv\\Scripts\\python.exe tests\\test_regression.py      (no extra deps)
  or: venv\\Scripts\\python.exe -m pytest tests\\test_regression.py   (if pytest installed)

Groups:
  REAL_LEGITIMATE      — real, well-known sites incl. login pages (false-positive guard).
  REAL_PHISHING        — real URLs from the OpenPhish public feed, 2026-10-28 snapshot.
                         These are held out of training (see train_v2.py external split).
  SYNTHETIC_PATTERNS   — hand-written URLs that follow classic phishing patterns. They
                         are NOT verified real-world phishing; they check that the model
                         reacts to the patterns, nothing more.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.feature_extractor import FEATURE_NAMES, FEATURE_VERSION, extract_features  # noqa: E402
from app.predictor import predictor  # noqa: E402

REAL_LEGITIMATE = [
    "https://www.google.com/",
    "https://github.com/login",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.amazon.com/gp/help/customer/display.html",
    "https://www.microsoft.com/en-us/microsoft-365",
    "https://www.apple.com/shop/buy-iphone",
    "https://stackoverflow.com/questions/tagged/python",
    "https://www.python.org/downloads/",
    "https://www.paypal.com/in/signin",
    "https://www.netflix.com/login",
    "https://docs.python.org/3/library/argparse.html",
    "https://www.linkedin.com/login",
    "https://www.bbc.co.uk/news",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
]

SYNTHETIC_PATTERNS = [
    "http://secure-paypal-verify-login.tk/account/update",
    "http://192.168.45.12/wp-admin/verify-account.php",
    "https://xn--pple-43d.com/id/confirm",
    "http://user@your-bank-secure.com/login.php?verify=1&session=abc123",
    "http://amaz0n-account-recovery.click/wallet/confirm",
    "http://microsoft-office365-login.gq/reset-password?token=9f8a7b",
    "http://netflix-account-suspended-billing.men/signin",
    "https://paypal.com.secure-login-verify.xyz/webscr.php?cmd=_login",
    "https://help-fb-id-6235698.firebaseapp.com/",
]

EXTERNAL_FEED = ROOT / "data" / "external" / "openphish_feed_20261028.txt"

MIN_LEGIT_ACCURACY = 0.85
MIN_SYNTHETIC_RECALL = 0.85
MIN_REAL_PHISH_RECALL = 0.70


def _real_phishing():
    if not EXTERNAL_FEED.exists():
        return []
    return [line.strip() for line in EXTERNAL_FEED.read_text(encoding="utf-8").splitlines() if line.strip()]


def _rate(urls, label):
    results = [(u, predictor.predict(u)) for u in urls]
    hits = [r for r in results if r[1]["prediction"] == label]
    return len(hits) / max(1, len(results)), results


def test_feature_contract_matches_model():
    assert predictor.is_loaded, "model not loaded"
    meta = json.loads((ROOT / "model" / "metadata.json").read_text())
    assert meta["feature_names"] == FEATURE_NAMES
    assert meta.get("feature_version") == FEATURE_VERSION
    assert predictor.model.n_features_in_ == len(FEATURE_NAMES)
    assert meta["label_mapping"] == {"0": "legitimate", "1": "phishing"}


def test_scheme_and_www_invariance():
    base = extract_features("example.com/path?q=1")
    for variant in ["http://example.com/path?q=1", "https://www.example.com/path?q=1", "HTTPS://WWW.EXAMPLE.COM/path?q=1"]:
        assert extract_features(variant) == base, variant
    assert extract_features("https://example.com/") == extract_features("example.com")


def test_api_contract_fields():
    out = predictor.predict("https://www.google.com/")
    for key in ["prediction", "probability", "probability_phishing", "confidence", "model_version", "top_features"]:
        assert key in out
    assert out["prediction"] in ("phishing", "legitimate")
    assert (out["prediction"] == "phishing") == (out["probability_phishing"] >= 0.5)
    assert 0.0 <= out["probability_phishing"] <= 1.0
    assert out["risk_band"] in ("low", "uncertain", "high")


def test_api_rejects_unscannable_input():
    from app.main import _is_scannable

    for bad in ["javascript:alert(1)", "not a url at all", "ftp://example.com/x", "http://", "localhost"]:
        assert not _is_scannable(bad), bad
    for good in ["https://www.google.com/", "example.com/login", "http://192.168.1.5/login.php", "HTTP://EXAMPLE.COM"]:
        assert _is_scannable(good), good


def test_known_legitimate():
    rate, results = _rate(REAL_LEGITIMATE, "legitimate")
    bad = [(u, r["probability_phishing"]) for u, r in results if r["prediction"] != "legitimate"]
    assert rate >= MIN_LEGIT_ACCURACY, f"legit accuracy {rate:.2f}; flagged: {bad}"


def test_synthetic_phishing_patterns():
    rate, results = _rate(SYNTHETIC_PATTERNS, "phishing")
    missed = [(u, r["probability_phishing"]) for u, r in results if r["prediction"] != "phishing"]
    assert rate >= MIN_SYNTHETIC_RECALL, f"pattern recall {rate:.2f}; missed: {missed}"


def test_real_phishing_feed_recall():
    urls = _real_phishing()
    if not urls:
        return
    rate, _ = _rate(urls, "phishing")
    assert rate >= MIN_REAL_PHISH_RECALL, f"OpenPhish recall {rate:.2f} < {MIN_REAL_PHISH_RECALL}"


if __name__ == "__main__":
    failures = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS  {name}")
            except AssertionError as exc:
                failures += 1
                print(f"FAIL  {name}: {exc}")
    sys.exit(1 if failures else 0)
