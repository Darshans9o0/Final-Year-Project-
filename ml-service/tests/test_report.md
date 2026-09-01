# PhishCatcher ML — Test Report

## Known legitimate (6/10 correct)

| URL | Expected | Predicted | P(phishing) | Result |
|---|---|---|---|---|
| `https://www.google.com` | legitimate | phishing | 0.554 | FAIL |
| `https://github.com/anthropics` | legitimate | legitimate | 0.293 | PASS |
| `https://en.wikipedia.org/wiki/Phishing` | legitimate | legitimate | 0.416 | PASS |
| `https://www.amazon.com/gp/help/customer/display.html` | legitimate | phishing | 0.541 | FAIL |
| `https://www.microsoft.com/en-us/microsoft-365` | legitimate | legitimate | 0.087 | PASS |
| `https://www.apple.com/shop/buy-iphone` | legitimate | legitimate | 0.364 | PASS |
| `https://stackoverflow.com/questions/tagged/python` | legitimate | phishing | 0.560 | FAIL |
| `https://www.mozilla.org/en-US/firefox/new/` | legitimate | phishing | 0.615 | FAIL |
| `https://www.python.org/downloads/` | legitimate | legitimate | 0.419 | PASS |
| `https://www.nytimes.com/section/technology` | legitimate | legitimate | 0.335 | PASS |

## Known phishing-pattern (synthetic) (9/10 correct)

| URL | Expected | Predicted | P(phishing) | Result |
|---|---|---|---|---|
| `http://secure-paypal-verify-login.tk/account/update` | phishing | phishing | 0.952 | PASS |
| `http://192.168.45.12/wp-admin/verify-account.php` | phishing | phishing | 0.979 | PASS |
| `https://xn--pple-43d.com/id/confirm` | phishing | phishing | 0.864 | PASS |
| `http://appleid-support-billing.info/signin?redirect=account` | phishing | phishing | 0.930 | PASS |
| `http://bit.ly/3xAmpleFake` | phishing | legitimate | 0.499 | FAIL |
| `http://user@your-bank-secure.com/login.php?verify=1&session=abc123` | phishing | phishing | 0.916 | PASS |
| `http://amaz0n-account-recovery.click/wallet/confirm` | phishing | phishing | 0.940 | PASS |
| `http://microsoft-office365-login.gq/reset-password?token=9f8a7b` | phishing | phishing | 0.882 | PASS |
| `http://update-your-billing-info-now.top/` | phishing | phishing | 0.868 | PASS |
| `http://netflix-account-suspended-billing.men/signin` | phishing | phishing | 0.917 | PASS |

## Unseen URLs (expected legitimate) (7/8 correct)

| URL | Expected | Predicted | P(phishing) | Result |
|---|---|---|---|---|
| `https://www.rust-lang.org/learn` | legitimate | legitimate | 0.376 | PASS |
| `https://news.ycombinator.com/item?id=1` | legitimate | legitimate | 0.180 | PASS |
| `https://docs.python.org/3/library/argparse.html` | legitimate | legitimate | 0.460 | PASS |
| `https://blog.cloudflare.com/` | legitimate | legitimate | 0.108 | PASS |
| `https://www.who.int/health-topics/phishing` | legitimate | legitimate | 0.344 | PASS |
| `https://sub.example-shop.co.uk/products?id=42&ref=email` | legitimate | legitimate | 0.265 | PASS |
| `https://my-bank.example.com:8443/login` | legitimate | phishing | 0.867 | FAIL |
| `https://a.b.c.d.example.org/` | legitimate | legitimate | 0.140 | PASS |

## Summary: 22/28 correct (78.6%)

**False positives (legitimate flagged as phishing):** 5
- `https://www.google.com`
- `https://www.amazon.com/gp/help/customer/display.html`
- `https://stackoverflow.com/questions/tagged/python`
- `https://www.mozilla.org/en-US/firefox/new/`
- `https://my-bank.example.com:8443/login`

**False negatives (phishing missed as legitimate):** 1
- `http://bit.ly/3xAmpleFake`
