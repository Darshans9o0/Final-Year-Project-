"""
Manual evaluation of the trained model against curated URL lists, per the
"Testing" step of the ML task: known-legitimate, known-phishing-pattern,
and unseen URLs, with false positives/negatives called out explicitly.

This is a reporting script, not a strict pass/fail test suite — a heuristic
lexical model will not be 100% correct on hand-picked edge cases, and that's
exactly the information this script surfaces. Run it after training:

    venv/Scripts/python.exe tests/test_predictions.py

Writes a Markdown report to tests/test_report.md and also prints it.

Note: the "phishing-pattern" URLs below are SYNTHETIC examples that mimic
common phishing structure (lookalike/hyphenated domains, credential-lure
keywords, raw IPs, punycode, etc.) — they are not live malicious sites.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.predictor import predictor  # noqa: E402

KNOWN_LEGITIMATE = [
    "https://www.google.com",
    "https://github.com/anthropics",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.amazon.com/gp/help/customer/display.html",
    "https://www.microsoft.com/en-us/microsoft-365",
    "https://www.apple.com/shop/buy-iphone",
    "https://stackoverflow.com/questions/tagged/python",
    "https://www.mozilla.org/en-US/firefox/new/",
    "https://www.python.org/downloads/",
    "https://www.nytimes.com/section/technology",
]

# Synthetic — structurally typical of phishing, not real registered malicious sites.
KNOWN_PHISHING_PATTERN = [
    "http://secure-paypal-verify-login.tk/account/update",
    "http://192.168.45.12/wp-admin/verify-account.php",
    "https://xn--pple-43d.com/id/confirm",
    "http://appleid-support-billing.info/signin?redirect=account",
    "http://bit.ly/3xAmpleFake",
    "http://user@your-bank-secure.com/login.php?verify=1&session=abc123",
    "http://amaz0n-account-recovery.click/wallet/confirm",
    "http://microsoft-office365-login.gq/reset-password?token=9f8a7b",
    "http://update-your-billing-info-now.top/",
    "http://netflix-account-suspended-billing.men/signin",
]

# A mix of smaller/real sites and awkward-but-legitimate structures — meant
# to be "unseen" relative to the training distribution and to the two lists
# above.
UNSEEN = [
    "https://www.rust-lang.org/learn",
    "https://news.ycombinator.com/item?id=1",
    "https://docs.python.org/3/library/argparse.html",
    "https://blog.cloudflare.com/",
    "https://www.who.int/health-topics/phishing",  # deliberately awkward path
    "https://sub.example-shop.co.uk/products?id=42&ref=email",
    "https://my-bank.example.com:8443/login",  # non-standard port, but on a plain example domain
    "https://a.b.c.d.example.org/",  # deep subdomains, legitimate structure
]


def run_group(name: str, urls: list, expected_label: str):
    rows = []
    for url in urls:
        result = predictor.predict(url)
        correct = result["prediction"] == expected_label
        rows.append(
            {
                "url": url,
                "expected": expected_label,
                "predicted": result["prediction"],
                "probability_phishing": result["probability_phishing"],
                "correct": correct,
            }
        )
    return rows


def format_report(groups: dict) -> str:
    lines = ["# PhishCatcher ML — Test Report", ""]
    total, total_correct = 0, 0
    false_positives, false_negatives = [], []

    for group_name, rows in groups.items():
        correct = sum(1 for r in rows if r["correct"])
        total += len(rows)
        total_correct += correct
        lines.append(f"## {group_name} ({correct}/{len(rows)} correct)")
        lines.append("")
        lines.append("| URL | Expected | Predicted | P(phishing) | Result |")
        lines.append("|---|---|---|---|---|")
        for r in rows:
            # Plain ASCII, not emoji — Windows' default console codepage
            # (cp1252) can't encode most emoji and would crash the print.
            mark = "PASS" if r["correct"] else "FAIL"
            lines.append(
                f"| `{r['url']}` | {r['expected']} | {r['predicted']} | "
                f"{r['probability_phishing']:.3f} | {mark} |"
            )
            if not r["correct"]:
                if r["expected"] == "legitimate" and r["predicted"] == "phishing":
                    false_positives.append(r["url"])
                elif r["expected"] == "phishing" and r["predicted"] == "legitimate":
                    false_negatives.append(r["url"])
        lines.append("")

    lines.append(f"## Summary: {total_correct}/{total} correct ({total_correct / total:.1%})")
    lines.append("")
    lines.append(f"**False positives (legitimate flagged as phishing):** {len(false_positives)}")
    for u in false_positives:
        lines.append(f"- `{u}`")
    lines.append("")
    lines.append(f"**False negatives (phishing missed as legitimate):** {len(false_negatives)}")
    for u in false_negatives:
        lines.append(f"- `{u}`")
    lines.append("")

    return "\n".join(lines)


def main():
    if not predictor.is_loaded:
        print("No trained model found — run training/train.py first.")
        sys.exit(1)

    groups = {
        "Known legitimate": run_group("Known legitimate", KNOWN_LEGITIMATE, "legitimate"),
        "Known phishing-pattern (synthetic)": run_group("Known phishing-pattern", KNOWN_PHISHING_PATTERN, "phishing"),
        "Unseen URLs (expected legitimate)": run_group("Unseen URLs", UNSEEN, "legitimate"),
    }

    report = format_report(groups)

    out_path = Path(__file__).resolve().parent / "test_report.md"
    out_path.write_text(report, encoding="utf-8")

    # Save the report to disk before printing — the console's codepage
    # shouldn't be able to take down a run that already produced the file.
    print(report.encode(sys.stdout.encoding or "utf-8", errors="replace").decode(sys.stdout.encoding or "utf-8"))
    print(f"\nReport written to {out_path}")


if __name__ == "__main__":
    main()
