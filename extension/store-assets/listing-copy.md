# Chrome Web Store listing — copy-paste values

## Short description (132 char max)

```
Real-time phishing detection for any link — instant risk score powered by a Random Forest ML model.
```
(101 characters)

## Detailed description

```
PhishCatcher checks whether a link is likely to be a phishing site — right from your browser toolbar.

Click the extension icon on any page, hit "Analyze Website," and PhishCatcher sends the URL to its detection pipeline: lexical and domain analysis (URL structure, hyphens, punycode, TLD reputation, HTTPS, WHOIS domain age) combined with a Random Forest machine learning model trained on real phishing and legitimate URL patterns.

You get back a clear verdict — Safe or Phishing Detected — plus:
• A 0–100 risk score and risk level (Low / Medium / High / Critical)
• A confidence percentage from the ML model
• The specific reasons a site was flagged (spoofed domain patterns, missing HTTPS, credential-lure keywords, and more)
• A plain-language recommendation

WHAT IT DOES
• Reads the URL of the page you're currently viewing, only when you click "Analyze Website"
• Sends that URL to PhishCatcher's own scanning API for analysis
• Displays the result directly in the popup

WHAT IT DOESN'T DO
• No background browsing tracking — it only checks the one URL you submit
• No page content is read, just the URL
• No ads, no analytics, no data sold to third parties

Built as a computer science final-year project demonstrating a full phishing-detection pipeline: lexical/domain heuristics plus a trained Random Forest classifier, in a browser extension front-end.

See the Privacy Policy link below for full details on data handling.
```

## Category

Closest fit in the current Chrome Web Store taxonomy: **Productivity** or **Tools** (the exact
category list can shift — pick whichever matches what you see in the dashboard dropdown; either
is defensible for a URL-checking utility).

## Language

English (United States)

## Icon

`extension/icons/icon128.png` (also embedded in the extension itself — same file, no separate
upload needed beyond what's already in the zip, but the dashboard's "Store icon" field wants it
uploaded again standalone).

## Screenshots

- `screenshot-1-safe.png` — 1280×800, shows a legitimate-site result
- `screenshot-2-phishing.png` — 1280×800, shows a phishing-detected result

Both are genuine captures of the real popup UI, staged with real values this project's pipeline
already produced live (not fabricated numbers) — see this conversation's earlier end-to-end ML
verification for the source data.

## Privacy policy URL

```
https://claude.ai/code/artifact/dbe8e30e-c14e-47f3-8ff3-3f8400207f14
```

**Before submitting**, open that link and click **Share** (top right) to make it
public — it's private by default, and Google's reviewers can't access a private
page. Support contact listed on the page: `darshansh693@gmail.com`.
