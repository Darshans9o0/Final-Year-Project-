# PhishCatcher Backend

Node.js/Express API that sits between the React frontend and the phishing
detection pipeline: URL/domain/content analysis + the Python ML (Random
Forest) service.

```
React Frontend → Node.js API → Feature Analysis / Python ML Service
               → Random Forest Prediction → Node.js → React Result Page
```

## Setup

```bash
npm install
cp .env.example .env   # edit as needed — see below
npm run dev             # nodemon, auto-restart
# or
npm start
```

Server listens on `PORT` (default `5000`). Health check: `GET /api/health`.

### Environment variables (`.env`)

| Variable | Purpose |
| --- | --- |
| `PORT` | HTTP port |
| `CORS_ORIGIN` | Comma-separated list of allowed frontend origins |
| `ML_SERVICE_URL` | Python ML microservice **base URL** (e.g. `http://localhost:8000`, no path — `/predict` etc. are appended in code) |
| `ML_SERVICE_TIMEOUT_MS` | Timeout for the ML call |
| `ML_FALLBACK_ENABLED` | If `true`, use a local heuristic score when the ML service is unreachable, instead of failing the scan |
| `CONTENT_FETCH_TIMEOUT_MS` / `CONTENT_FETCH_MAX_BYTES` | Limits when fetching the scanned webpage |
| `WHOIS_TIMEOUT_MS` | Timeout for the WHOIS lookup |
| `REQUEST_TIMEOUT_MS` | Overall inbound request timeout on `/api/scan` |
| `RATE_LIMIT_WINDOW_MS` / `RATE_LIMIT_MAX` | Basic rate limiting for `/api/scan` |
| `MONGODB_URI` | MongoDB connection string. Unset = app still runs; only `/api/auth/*` and `/api/scan/history` respond `503` |
| `JWT_SECRET` | JWT signing secret. Unset = a random one is generated per process (tokens don't survive a restart) — set a real value outside local dev |
| `JWT_EXPIRES_IN` | Token lifetime (default `7d`) |

No MongoDB installed locally? `npm run dev:db` starts a real, zero-install
local instance (via `mongodb-memory-server`) and prints the `MONGODB_URI`
to put in `.env`. Data is temporary — fine for dev, not for anything you
need to keep.

## API

### `POST /api/scan`

```json
{ "url": "https://example.com" }
```

Response (`200`):

```json
{
  "success": true,
  "data": {
    "url": "https://example.com/",
    "scannedAt": "2026-08-31T08:49:09.784Z",
    "processingTimeMs": 517,
    "prediction": "legitimate",
    "confidence": 92.4,
    "riskScore": 12,
    "riskLevel": "LOW",
    "recommendation": "No significant risk indicators were detected...",
    "suspiciousFactors": ["..."],
    "urlAnalysis": { "safe": true, "score": 0, "available": true, "reasons": [...], "details": [...] },
    "domainAnalysis": { "safe": true, "score": 5, "available": true, "reasons": [...], "details": [...] },
    "contentAnalysis": { "safe": true, "score": 0, "available": true, "reasons": [...], "details": [...] },
    "mlModel": {
      "prediction": "legitimate",
      "probabilityPhishing": 0.08,
      "confidence": 0.92,
      "modelVersion": "rf-v1",
      "isFallback": false,
      "topFeatures": []
    }
  }
}
```

Errors follow `{ "success": false, "error": { "message": "...", "code": "..." } }`
with an appropriate HTTP status (`400` invalid/blocked URL, `429` rate
limited, `502`/`504` upstream failures, `503` timeout).

`riskLevel` is one of `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`, derived from a
weighted blend of the ML probability and the three heuristic analysis
scores (see [`src/utils/riskEngine.js`](src/utils/riskEngine.js)).

If the request carries `Authorization: Bearer <token>` for a logged-in user,
the response also includes `"savedToHistory": true/false` and the scan is
saved to that user's history (see below) — **entirely optional**: omit the
header and everything behaves exactly as in Phase 1 (this is what the
Chrome extension and the public scanner page do).

### Authentication

| Endpoint | Auth | Body / Query | Notes |
| --- | --- | --- | --- |
| `POST /api/auth/register` | none | `{ email, password, name? }` | password ≥ 8 chars; `409 EMAIL_ALREADY_EXISTS` on duplicate |
| `POST /api/auth/login` | none | `{ email, password }` | `401 INVALID_CREDENTIALS` on any mismatch (never reveals which) |
| `GET /api/auth/me` | required | — | current user from the token |

Both register and login return `{ token, user: { id, email, name } }` on
success (`201` / `200`). Passwords are hashed with bcrypt (`bcryptjs`, 10
salt rounds) — plaintext is never stored or logged. Pass the token as
`Authorization: Bearer <token>` on subsequent requests.

### Scan history

`GET /api/scan/history?page=&limit=` — requires auth, **always scoped to
the requesting user** (`req.user.id` from the verified token, never a
client-supplied id). Returns:

```json
{
  "success": true,
  "data": {
    "scans": [
      {
        "id": "...", "url": "...", "prediction": "phishing", "confidence": 95.2,
        "riskScore": 74, "riskLevel": "HIGH", "suspiciousFactors": ["..."],
        "recommendation": "...", "modelVersion": "rf-v1-...", "isFallback": false,
        "scannedAt": "2026-09-01T03:01:50.878Z", "createdAt": "2026-09-01T03:01:50.879Z"
      }
    ],
    "pagination": { "page": 1, "limit": 20, "total": 2, "totalPages": 1 }
  }
}
```

Saving a scan is a **best-effort, non-blocking side effect** of
`POST /api/scan` (`services/historyService.js`), by design: it never fails
or delays the scan response. If MongoDB is down, `saveScan` checks the
connection state before attempting a write (rather than waiting out driver
retries) and bails out in milliseconds, returning `savedToHistory: false`.

## Structure

```
src/
├── controllers/
│   ├── scanController.js           # HTTP layer: parse request, call service, shape response
│   └── authController.js           # register / login / me
├── routes/
│   ├── scanRoutes.js                # POST /api/scan (optionalAuth) + GET /api/scan/history (requireAuth)
│   └── authRoutes.js                # /api/auth/register, /login, /me
├── services/
│   ├── scanService.js              # orchestrates the whole pipeline — UNTOUCHED by auth/history work
│   ├── mlService.js                # ONLY module that talks to the Python ML service
│   ├── analysisService.js          # runs url/domain/content analyzers concurrently
│   ├── historyService.js           # best-effort save + paginated fetch of a user's scans
│   └── analysis/
│       ├── urlAnalyzer.js          # lexical/structural URL checks (no network)
│       ├── domainAnalyzer.js       # DNS + WHOIS checks
│       └── contentAnalyzer.js      # SSRF-guarded page fetch + static HTML analysis
├── models/
│   ├── User.js                     # email (unique), passwordHash (bcrypt, select:false), name
│   └── Scan.js                     # one saved scan, ref'd to a user
├── utils/
│   ├── validateUrl.js              # input validation/normalization
│   ├── validateAuth.js             # email/password validation for register/login
│   ├── jwt.js                      # sign/verify helpers
│   ├── ssrfGuard.js                # private/internal network protection for outbound fetches
│   ├── whoisClient.js              # minimal WHOIS client (best-effort)
│   ├── riskEngine.js               # risk score/level/recommendation calculation
│   ├── AppError.js / logger.js
├── middleware/
│   ├── errorHandler.js             # centralized error + 404 handling
│   ├── requestTimeout.js           # per-request timeout guard
│   ├── authMiddleware.js           # requireAuth (401 if missing/invalid) + optionalAuth (never rejects)
│   └── requireDb.js                # 503 if MongoDB isn't connected (auth + history routes only)
├── config/
│   ├── index.js                     # env-driven config, one place to read process.env
│   └── db.js                        # mongoose.connect — never throws, core scanning works without it
├── app.js                          # express app wiring (no business logic)
└── server.js                       # process entrypoint

scripts/start-dev-mongo.js          # optional zero-install local MongoDB for dev (see below)
```

## Security notes

- **SSRF protection**: before fetching the scanned page, the target
  hostname is resolved and rejected if it (or any redirect hop) points at a
  private/loopback/link-local/reserved address (`src/utils/ssrfGuard.js`).
  The connection is then pinned to the validated IP to avoid DNS-rebinding
  races. Domain/URL analysis still runs even when the page fetch is
  blocked — only the content-analysis section is marked `available: false`.
- **No script execution**: the scanned page is fetched as raw text and
  parsed with `cheerio` (a DOM/markup parser, not a browser) — nothing from
  the target site is ever executed.
- **Input validation**: only `http`/`https` URLs are accepted; everything
  else (`javascript:`, `file:`, `data:`, malformed input) is rejected with
  `400` before any analysis runs.
- **Timeouts everywhere**: ML calls, page fetches, and WHOIS lookups each
  have their own timeout, plus an overall per-request timeout so a hung
  upstream can't hang the API.

## ML integration

`src/services/mlService.js` is the single seam to the Python service. It
expects `POST {ML_SERVICE_URL}/predict` (`ML_SERVICE_URL` is a base URL) with
`{ url, features }` and a JSON response shaped like:

```json
{
  "prediction": "phishing",
  "probability_phishing": 0.93,
  "confidence": 0.93,
  "model_version": "rf-v1",
  "top_features": [{ "name": "url_length", "importance": 0.21 }]
}
```

Swapping the model, moving it behind a queue, or changing the algorithm
entirely only touches this file — nothing else in the codebase knows about
"Random Forest" specifically. If the service is unreachable and
`ML_FALLBACK_ENABLED=true`, a deterministic heuristic score is returned
instead (marked `isFallback: true`) so the rest of the app keeps working
before the Python service exists.

## Roadmap

- **Phase 1**: URL in → Node API → analysis + ML → prediction → JSON
  response the React result page can render directly.
- **Phase 2 (this)**: MongoDB + user auth (register/login/JWT) + scan
  history, layered on top of Phase 1 without changing any of its files —
  scanning works identically with or without a logged-in user.
- **Phase 3**: dashboard statistics and advanced features.
