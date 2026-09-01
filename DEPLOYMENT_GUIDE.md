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
- The trained model (`ml-service/model/random_forest.joblib`, ~170MB) is
  tracked with **Git LFS** (already set up — see `.gitattributes`). GitHub's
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
5. Confirm it's alive: visit `<that-url>/health` — should return `{"status":"ok","model_loaded":true,...}`.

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
   - **Build Command**: `npm install`
   - **Start Command**: `node src/server.js`
   - **Instance Type**: Free
3. Environment variables (**Environment** tab):
   | Key | Value |
   | --- | --- |
   | `NODE_ENV` | `production` |
   | `MONGODB_URI` | the Atlas connection string from step 2 |
   | `ML_SERVICE_URL` | the ML service URL from step 3 (base URL, no `/predict`) |
   | `JWT_SECRET` | a long random string — generate one with `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"` |
   | `JWT_EXPIRES_IN` | `7d` |
   | `CORS_ORIGIN` | leave as `http://localhost:5173` for now — you'll update this in step 6 once the frontend has a URL |
4. Deploy, then copy this service's URL (e.g. `https://phishcatcher-backend.onrender.com`).
5. Confirm: visit `<that-url>/api/health` — should return `{"success":true,"data":{"status":"ok",...}}`.

## 5. Deploy the frontend (Vercel)

1. Sign up at [vercel.com](https://vercel.com) (free) and connect GitHub.
2. **Add New** → **Project** → select this repo.
3. **Root Directory**: `phishcatcher-frontend`
4. Framework preset: Vite (auto-detected).
5. **Environment Variables**: add `VITE_API_BASE_URL` = the backend URL from step 4.
6. Deploy, then copy the resulting URL (e.g. `https://phishcatcher.vercel.app`).

## 6. Close the loop: fix CORS

Go back to the Render backend service (step 4) → Environment → set
`CORS_ORIGIN` to the Vercel URL from step 5 → save (Render redeploys
automatically). Without this step the deployed frontend's requests will be
blocked by the backend's CORS policy.

## 7. Point the Chrome extension at the deployed backend (optional)

The extension currently talks to `http://localhost:4500` — fine for local
dev/demo, but if you want the *downloaded extension* to work against the
live deployment instead of a local backend:

1. In `extension/popup.js`, change `API_BASE_URL` to the backend URL from step 4.
2. In `extension/manifest.json`, change the `host_permissions` entry to match (e.g. `"https://phishcatcher-backend.onrender.com/*"`).
3. Run `npm run build:extension` in `phishcatcher-frontend/` to regenerate the downloadable zip.

Leave this step alone if you're fine with the extension only working while
your local backend is running — that's still a completely valid way to
demo it.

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
