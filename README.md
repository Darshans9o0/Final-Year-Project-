# PhishCatcher — Hybrid ML-Based Phishing URL Detection System

PhishCatcher detects phishing websites in real time by combining a **machine-learning classifier** with **rule-based security analysis** of the URL, the domain (DNS / WHOIS) and the live page content. It is available as a **web application** and a **Chrome extension**.

**Live demo:** https://safelink-analyzer-fyp.vercel.app

---

## Features

- **Instant URL scanning** with a risk score (0–100), risk level (LOW / MEDIUM / HIGH / CRITICAL) and a plain-language recommendation
- **Explainable results** — every verdict lists the suspicious factors that caused it
- **Machine-learning prediction** — HistGradientBoosting model trained on 356,931 URLs using 35 lexical features
- **URL analysis** — IP hosts, `@` tricks, punycode / homograph attacks, URL shorteners, high-abuse TLDs, free hosting, brand impersonation, lookalike and leetspeak brands (`paypa1`, `amaz0n`), lure-word and threat-word domains
- **Domain analysis** — DNS (A / MX / NS), WHOIS domain age and registrar, detection of non-existent domains
- **Content analysis** — login forms, forms submitting to another domain, hidden iframes, meta-refresh redirects
- **User accounts** — signup / login with JWT, personal scan history stored in MongoDB
- **Chrome extension** — scan the current tab in one click
- **Graceful degradation** — if the ML service or database is unavailable, scanning still works

## Architecture

```
 React web app / Chrome extension
            │  REST (JSON)
            ▼
 Node.js + Express API ──────────── MongoDB Atlas (users, scan history)
   ├─ URL analyzer
   ├─ Domain analyzer (DNS, WHOIS)
   ├─ Content analyzer (HTML parsing)
   └─ Risk engine (ML + heuristics)
            │  REST (JSON)
            ▼
 Python FastAPI ML service (HistGradientBoosting, 35 features)
```

## Tech Stack

| Layer | Technologies |
| --- | --- |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS, React Router |
| Backend | Node.js, Express, Mongoose, Cheerio, Axios |
| Security | bcrypt, JWT, Helmet, express-rate-limit, CORS whitelist, SSRF guard |
| Machine learning | Python, scikit-learn, pandas, NumPy, FastAPI, Pydantic, joblib |
| Database | MongoDB Atlas |
| Extension | Chrome Extension, Manifest V3 |
| Deployment | Vercel (frontend), Render (API + ML service), Git LFS (model files) |

## Machine-Learning Model

| | |
| --- | --- |
| Algorithm | HistGradientBoostingClassifier (gradient-boosted decision trees) |
| Baseline compared | Random Forest (v1 and v2) |
| Training data | 356,931 URLs — PhiUSIIL Phishing URL Dataset (UCI #967) + legitimate URLs |
| Features | 35 lexical URL features (lengths, counts, ratios, Shannon entropy, binary indicators) |
| Split | Grouped by registered domain (no site appears in both train and test) |
| Class imbalance | Balanced class weights |
| Decision threshold | 0.716, tuned on validation data for a false-positive rate ≤ 2% |

**Results on the held-out test set (53,642 URLs):**

| Metric | Random Forest (v1) | HistGradientBoosting (final) |
| --- | --- | --- |
| Accuracy | — | **89.9%** |
| ROC-AUC | 0.737 | **0.916** |
| PR-AUC | 0.569 | **0.859** |
| Phishing precision | 0.381 | **0.917** |
| False-positive rate | 28.3% | **2.0%** |
| Recall on live OpenPhish URLs (external) | 66.9% | **92.6%** |

Full details: [ml-service/MODEL_V2_REPORT.md](ml-service/MODEL_V2_REPORT.md)

## Risk Scoring

The final score blends the ML probability with the heuristic analysis:

- **Base:** 50% ML score + 50% heuristic score (60% max + 40% average of URL, domain and content scores)
- **Established domains** (older than one year, HTTPS, no red flags) weight heuristics higher (70/30) to avoid false alarms on real login pages
- **Decisive signals** (lookalike brands, lure-word or threat-word domains, non-existent domains) set a minimum risk score
- **Verdict:** score ≥ 45 is classified as phishing

## Project Structure

```
phishcatcher-frontend/   React web application
Backend/                 Node.js REST API: analyzers, risk engine, auth, history
ml-service/              FastAPI ML service, training pipeline, trained model, tests
extension/               Chrome extension (Manifest V3)
render.yaml              Render deployment configuration
```

## Running Locally

Requirements: Node.js 20+, Python 3.12, a MongoDB connection string.

```bash
# 1. ML service (port 8000)
cd ml-service
python -m venv venv
venv\Scripts\activate            # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000

# 2. Backend — copy .env.example to .env, set PORT=4500 and MONGODB_URI
cd Backend
npm install
npm start

# 3. Frontend (port 5173)
cd phishcatcher-frontend
npm install
npm run dev
```

Load the extension: `chrome://extensions` → enable **Developer mode** → **Load unpacked** → select the `extension/` folder.

## Testing

```bash
cd Backend && npm test                                 # API, validation, SSRF and rule tests
cd ml-service && venv\Scripts\python tests\test_regression.py   # model regression tests
```

## API

| Method | Endpoint | Description |
| --- | --- | --- |
| POST | `/api/scan` | Scan a URL (`{ "url": "example.com" }`) |
| GET | `/api/scan/history` | Logged-in user's scan history |
| POST | `/api/auth/register` | Create an account |
| POST | `/api/auth/login` | Log in, returns a JWT |
| GET | `/api/health` | Service and database status |
| POST | `/predict` (ML service) | ML prediction for a URL |

## Limitations and Future Work

- A live phishing page with a completely ordinary domain name can still be missed; no detector is perfect, which is why results show a score and reasons rather than only a yes/no
- Future work: visual similarity of page screenshots (CNN), transformer models on page HTML, live threat-intelligence feeds, Chrome Web Store release

## Dataset Credit

PhiUSIIL Phishing URL Dataset — A. Prasad and S. Chandra (2023), UCI Machine Learning Repository, CC BY 4.0.
