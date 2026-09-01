import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.predictor import predictor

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

UNSEEN = [
    "https://www.rust-lang.org/learn",
    "https://news.ycombinator.com/item?id=1",
    "https://docs.python.org/3/library/argparse.html",
    "https://blog.cloudflare.com/",
    "https://www.who.int/health-topics/phishing",
    "https://sub.example-shop.co.uk/products?id=42&ref=email",
    "https://my-bank.example.com:8443/login",
    "https://a.b.c.d.example.org/",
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

    print(report.encode(sys.stdout.encoding or "utf-8", errors="replace").decode(sys.stdout.encoding or "utf-8"))
    print(f"\nReport written to {out_path}")


if __name__ == "__main__":
    main()
