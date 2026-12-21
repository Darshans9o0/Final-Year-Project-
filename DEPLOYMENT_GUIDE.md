# Deploying PhishCatcher

Four pieces need hosting: the React frontend, the Node backend, the Python ML
service, and MongoDB. This guide uses free tiers throughout — good for a
project demo/viva, not meant as a production SLA.

| Piece | Host | Why this one |
| --- | --- | --- |
| React frontend | **Vercel** | Free, zero-config for Vite, auto-deploys on every push |
| Node backend | **Render** (free web service) | Runs a long-lived Express process, simple env-var config |
| Python ML service | **Render** (free web service) | Same platform as the backend, one dashboard for both |
| MongoDB | **MongoDB Atlas** (free M0 cluster) | Genuinely free forever (unlike Render's spin-down free tier), and finally persistent — replaces the ephemeral `mongodb-memory-server` used for local dev |
| Chrome extension | *(unchanged)* | Still the download-and-guide flow already built — see step 7 for the one line that needs updating once the backend has a real URL |

**Honest free-tier caveats:**
- Render's free web services **spin down after 15 minutes idle** and take
  ~30–60s to wake back up on the next request — the first scan after a quiet
  period will be slow. Fine for a demo, worth mentioning if someone's
  watching.
- The deployed model is `ml-service/model/hgb-v2-20261028.joblib` (~1.3MB, named in
  `ml-service/model/metadata.json`). Every `ml-service/model/*.joblib` is tracked with
  **Git LFS** (see `.gitattributes`), including the old 168MB v1
  `random_forest.joblib`, which is no longer loaded but is still cloned on each deploy. GitHub's
  free LFS bandwidth is 1GB/month; each deploy that re-clones the repo counts
  against that, so it comfortably covers occasional redeploys, not
  constant ones.

Steps 1–6 each need an account only you can create — I can prepare
everything else, but these need your login/payment-free signup.

## 1. Push the code to GitHub

Nothing's been pushed yet — Render and Vercel both deploy by connecting to
your GitHub repo.

```bash
git push origin main
```

The first push will upload the LFS-tracked model file too (~170MB) — this
one push will take a few minutes on a normal connection.

## 2. MongoDB Atlas

1. Sign up at [mongodb.com/cloud/atlas](https://www.mongodb.com/cloud/atlas) (free, no card required for the M0 tier).
2. Create a free **M0** cluster (any region close to you).
3. **Database Access** → add a database user (username + password — save these).
4. **Network Access** → add IP address `0.0.0.0/0` (allow from anywhere — Render's IPs aren't static on the free tier, so this is the practical option for a demo deployment).
5. **Connect** → **Drivers** → copy the connection string. It looks like:
   ```
   mongodb+srv://<username>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority
   ```
   Add a database name before the `?`: `.../phishcatcher?retryWrites=...`

Keep this connection string — it's `MONGODB_URI` in step 4.

## 3. Deploy the ML service (Render)

1. Sign up at [render.com](https://render.com) (free) and connect your GitHub account.
2. **New** → **Web Service** → select this repo.
3. Render should detect `render.yaml` at the repo root and offer to deploy
   both services from it (**Blueprint**) — if so, use that and skip to step
   4. Otherwise configure manually:
   - **Root Directory**: `ml-service`
   - **Runtime**: Python 3
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Instance Type**: Free
4. Deploy, then copy the service's URL (e.g. `https://phishcatcher-ml-service.onrender.com`).
5. Confirm it's alive: visit `<that-url>/health` — should return `{"status":"ok","model_loaded":true,"model_version":"hgb-v2-20261028"}`.
   Render also polls this path (`healthCheckPath` in `render.yaml`).

If `model_loaded` is `false`, Render didn't pull the LFS file — check the
build log for `git-lfs` output; if it's missing, Render's build environment
may need the "Git LFS" toggle enabled in service settings, or re-trigger the
deploy after confirming the push in step 1 actually included the LFS object
(`git lfs ls-files` locally should show it).

## 4. Deploy the Node backend (Render)

1. **New** → **Web Service** → same repo (or already created via the Blueprint in step 3).
2. If configuring manually:
   - **Root Directory**: `Backend`
   - **Runtime**: Node
   - **Build Command**: `npm ci --omit=dev`
   - **Node version**: 22 (`NODE_VERSION`; mongoose 9 needs Node ≥ 20.19)
   - **Start Command**: `node src/server.js`
   - **Instance Type**: Free
3. Environment variables (**Environment** tab):
   | Key | Value |
   | --- | --- |
   | `NODE_ENV` | `production` |
   | `MONGODB_URI` | the Atlas connection string from step 2 (the normal `mongodb+srv://` form works on Render) |
   | `ML_SERVICE_URL` | the ML service URL from step 3 (base URL, no `/predict`) |
   | `JWT_SECRET` | a long random string — generate one with `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"` |
   | `JWT_EXPIRES_IN` | `7d` |
   | `CORS_ORIGIN` | leave as `http://localhost:5173` for now — you'll update this in step 6 once the frontend has a URL |
   | `ALLOWED_EXTENSION_IDS` | *(optional)* the published extension ID(s); when unset any `chrome-extension://` origin is allowed |

   In production the backend **refuses to start without `JWT_SECRET`** and logs an error for any
   missing `MONGODB_URI` / `ML_SERVICE_URL` / `CORS_ORIGIN`. It trusts one proxy hop
   (`TRUST_PROXY`, default 1 in production) so rate limiting sees real client IPs on Render.
4. Deploy, then copy this service's URL (e.g. `https://phishcatcher-backend.onrender.com`).
5. Confirm: visit `<that-url>/api/health` — should return `{"success":true,"data":{"status":"ok","database":"connected",...}}`.
   `"database":"disconnected"` means Atlas is unreachable (check the URI and Network Access); the
   backend keeps retrying every 30s.
6. Free-tier note: the first scan after the ML service has slept can exceed `ML_SERVICE_TIMEOUT_MS`
   (8s) — that scan is scored by heuristics only (`mlModel.isFallback: true`); later scans use the model.

## 5. Deploy the frontend (Vercel)

1. Sign up at [vercel.com](https://vercel.com) (free) and connect GitHub.
2. **Add New** → **Project** → select this repo.
3. **Root Directory**: `phishcatcher-frontend`
4. Framework preset: Vite (auto-detected).
5. **Environment Variables**: add `VITE_API_BASE_URL` = the backend URL from step 4.
   The build **fails on purpose** if it is missing, so the site can never ship pointing at localhost.
   `VITE_` values are public (bundled into the browser JS) — never put secrets in them.
   `phishcatcher-frontend/vercel.json` rewrites all routes to `index.html`, so `/scanner`,
   `/history` and the extension's "View Full Analysis" link work on direct visits.
6. Deploy, then copy the resulting URL (e.g. `https://phishcatcher.vercel.app`).

## 6. Close the loop: fix CORS

Go back to the Render backend service (step 4) → Environment → set
`CORS_ORIGIN` to the Vercel URL from step 5 → save (Render redeploys
automatically). Without this step the deployed frontend's requests will be
blocked by the backend's CORS policy.

## 7. Chrome extension (automatic)

No manual edits are needed. When Vercel builds the frontend, `scripts/build-extension-zip.cjs`
packages `extension/` into `public/phishcatcher-extension.zip` with:

- `config.js` → `API_BASE_URL` = `VITE_API_BASE_URL`, `WEBSITE_URL` = Vercel's production domain
  (override with `EXTENSION_API_BASE_URL` / `EXTENSION_WEBSITE_URL`);
- `manifest.json` → `host_permissions` limited to that backend origin.

On Vercel/CI the packaging step refuses to build a zip that points at localhost. The `extension/`
folder itself keeps localhost defaults for local "Load unpacked" testing.

To test the deployed extension: download the zip from the live site, unzip it, open
`chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the unzipped folder.

## Result

```
https://phishcatcher.vercel.app          (frontend)
https://phishcatcher-backend.onrender.com     (Node API)
https://phishcatcher-ml-service.onrender.com  (Python ML)
MongoDB Atlas cluster                     (persistent scan history)
```

A real, shareable link — register, scan, log in from any device, and scan
history now survives restarts (unlike the local dev database, which is
ephemeral by design).
