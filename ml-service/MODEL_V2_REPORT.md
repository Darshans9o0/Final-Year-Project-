# PhishCatcher ML — v2 model report (2026-10-28)

Candidate: `model_candidates/v2/` · version `hgb-v2-20261028` · HistGradientBoostingClassifier · 35 URL-only features · 1.3 MB
Old model: `rf-v1-20260831` (RandomForest, 28 features, 168 MB), backed up in `backups/v1-20260831/`.

## 1. Why the old model missed phishing URLs

| # | Cause | Evidence |
|---|---|---|
| 1 | **Train/serve skew.** All 411,244 training URLs had *no scheme* (`paypal.com/...`), but the API always receives full URLs (`https://...`). `has_https` was 0 for every training row and 1 for most live requests; URL length and slash counts were shifted too. | 0.0% of training URLs contain `://`. On the new held-out test set (full URLs), v1 has a **28.3% false-positive rate** and misses 47.3% of phishing. |
| 2 | **Weak phishing recall even in-distribution.** | v1's own test: phishing recall **0.58** at threshold 0.5 (`backups/v1-20260831/metrics.json`). |
| 3 | **Label noise / outdated data.** The faizann24 `bad` class mixes malware, spam and defacement with phishing (~2016-era), e.g. `freebase.pw/vnc32.bin`, bare domains such as `kalantzis.net`. | Manual inspection of `data/raw/urls_raw.csv`. |
| 4 | **Untuned threshold** — fixed 0.5 with no validation set. | `predictor.py` v1. |
| 5 | **No leakage control** — random row split, so the same site could be in train and test, which inflates the reported metrics. | `train.py` used `train_test_split` on rows. |

Label mapping was checked and is correct in both versions (1 = phishing).

## 2. Datasets and licensing

| Dataset | Used? | License | Notes |
|---|---|---|---|
| **PhiUSIIL Phishing URL Dataset**, UCI #967 (Prasad & Chandra, 2023) — https://archive.ics.uci.edu/dataset/967 | **Yes — `URL` column + label only** | CC BY 4.0 (cite the paper) | 235,795 rows, 56 columns. Labels are **0 = phishing, 1 = legitimate** → inverted to the project convention. 30 of its features are HTML/page-content features (`LineOfCode`, `HasPasswordField`, `NoOfJS`…) and `URLSimilarityIndex`/`TLDLegitimateProb`/`URLCharProb` depend on the authors' reference corpora — none can be produced by `feature_extractor.py`, so they are **not used**. **Caveat:** every legitimate URL is a bare `https://www.<domain>` homepage, so on its own it would teach "has a path / no www / http → phishing". |
| faizann24 malicious-URL dataset (existing `data/raw/urls_raw.csv`) | **`good` rows only** (150k sample) | as per the original repo | Adds real legitimate URLs *with paths*, to counter PhiUSIIL's homepage-only legitimate class. `bad` rows excluded (malware/spam label noise). |
| LegitPhish, Mendeley `hx4m73v2sf` v2 | **Rejected** | CC BY 4.0 | Inspected the downloaded file: the "phishing" class is mostly URLhaus **malware payloads** (`http://123.8.163.4:33987/bin.sh`, `.exe`), and legitimate URLs are again `https://www.<domain>` homepages. Unsuitable for phishing detection. |
| OpenPhish public feed snapshot 2026-10-28 (300 URLs) | **External test only** | OpenPhish community feed terms | Live phishing ~3 years newer than PhiUSIIL → test of chronological generalisation. |
| Hacker News story links, 2026-10-16 → 10-28 (10,768 URLs) | **External test only** | public API | Real, diverse legitimate deep links. A few may be dubious; treated as legitimate. |

No synthetic URLs were added to training. The synthetic patterns in `tests/test_regression.py` are labelled as such and used only as tests.

## 3. Dataset statistics

| Stage | PhiUSIIL | faizann24 `good` |
|---|---|---|
| Raw rows | 235,795 (100,945 phishing / 134,850 legit) | 344,821 |
| After validation (length ≤ 2048, no whitespace) | 235,787 | 344,821 |
| After exact de-duplication | 235,362 | 344,800 |
| After malformed-host removal | 235,362 | 344,799 |
| Conflicting labels removed (same normalised URL labelled both ways) | 86 | 0 |
| After normalised de-duplication (scheme/`www.`/trailing-slash-insensitive) | 232,234 | 344,799 → sampled 150,000 |

Combined and de-duplicated: 381,739. Then **24,808 rows removed** whose site (registered domain) also appears in the external test sets, so they are truly unseen.

**Final: 356,931 URLs — 96,307 phishing / 260,624 legitimate, 242,047 distinct sites.**

Splits are **grouped by site** (registered domain, or full hostname on shared free-hosting suffixes such as `firebaseapp.com`), and the code asserts zero site overlap:

| Split | Rows | Phishing | Legitimate |
|---|---|---|---|
| Train | 250,130 | 69,584 | 180,546 |
| Validation (threshold tuning, model selection) | 53,159 | 13,413 | 39,746 |
| Test (scored once) | 53,642 | 13,310 | 40,332 |
| External OpenPhish | 296 | 296 | — |
| External Hacker News | 10,755 | — | 10,755 |

## 4. Feature compatibility

Training and inference both call `app/feature_extractor.py::extract_features` (feature_version `v2`).

- Every feature is computed on a **normalised URL** (scheme, leading `www.` and a lone trailing `/` removed), which removes skew #1 and PhiUSIIL's `https://www.` shortcut. A test asserts `http://`, `https://www.`, upper-case and scheme-less variants give identical vectors.
- `has_https` was **dropped** from the model, because it was a dataset artefact (PhiUSIIL legitimate = 100% https; faizann = 0%). The Node backend still penalises plain HTTP.
- New URL-only features: `is_free_hosting`, `brand_not_in_registered_domain`, `has_script_extension`, `query_length`, `digit_ratio_url`, `tld_length`, `longest_domain_token`, `longest_path_token`. The keyword and abuse-TLD lists were expanded, and `num_subdomains` is now computed relative to the registered domain (handles `co.uk`).
- `metadata.json` stores `feature_names`, `feature_version`, `label_mapping` and `decision_threshold`. The predictor refuses to load a model whose features or version don't match the extractor (it reports `model_loaded: false` and returns 503, so the backend falls back to heuristics), instead of silently predicting on misaligned columns.

## 5. Training and threshold

Two classifiers were trained with class-balanced weights: **RandomForest** (200 trees, depth 28) and **HistGradientBoosting** (400 iterations, early stopping). The model was selected **beforehand by validation PR-AUC**, which picked HistGradientBoosting.

Threshold: the lowest threshold whose **validation** false-positive rate is ≤ 2% (→ 0.716), i.e. maximum phishing recall within a fixed false-alarm budget. The API rescales the probability so that this threshold maps to 0.5, which keeps `probability_phishing ≥ 0.5 ⇔ prediction == "phishing"` and the Node risk blend consistent. The raw value is also returned as `raw_probability_phishing`.

## 6. Results (held-out data only)

### Model alone

| Set | Model | Phish P | Phish R | Phish F1 | Legit P | Legit R | FNR | FPR | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|---|---|---|---|
| Internal test (53,642) | v1 | 0.381 | 0.527 | 0.442 | 0.821 | 0.717 | 0.473 | 0.283 | 0.737 | 0.569 |
| Internal test | v2 RF | 0.931 | 0.625 | 0.748 | 0.888 | 0.985 | 0.375 | 0.015 | 0.911 | 0.850 |
| Internal test | **v2 HGB** | **0.917** | **0.653** | **0.763** | **0.895** | **0.980** | **0.347** | **0.020** | **0.916** | **0.859** |
| External (296 phish + 10,755 legit) | v1 | 0.235 | 0.669 | 0.347 | 0.990 | 0.940 | 0.331 | 0.060 | 0.901 | 0.615 |
| External | v2 RF | 0.322 | 0.885 | 0.472 | 0.997 | 0.949 | 0.115 | 0.051 | 0.980 | 0.711 |
| External | **v2 HGB** | **0.249** | **0.926** | **0.392** | **0.998** | **0.923** | **0.074** | **0.077** | **0.978** | **0.706** |

Confusion matrices for v2 HGB:
- Internal test: TN 39,541 · FP 791 · FN 4,616 · TP 8,694
- External: TN 9,927 · FP 828 · FN 22 · TP 274

External phishing precision looks low because the external set is 36:1 legitimate:phishing; the rates (FNR/FPR) are the meaningful numbers there.

Honest notes:
- Internal phishing recall (65%) is limited by PhiUSIIL phishing URLs that are bare homepages such as `http://www.hbah.com`. Nothing in the URL string distinguishes them; domain age and page content (handled in the Node backend) are needed for those.
- Model alone on external data, v2 HGB vs v2 RF: HGB has higher recall but more false positives (7.7% vs 5.1%). I kept the pre-declared validation-based choice rather than re-picking on the external set, which would turn it into a tuning set. RF can be chosen by re-running training and promoting if fewer false alarms are preferred.

### Full pipeline (frontend/extension → Node `/api/scan` → ML), 174 URLs, same sample for both

| Group | v1 pipeline | v2 pipeline |
|---|---|---|
| Live OpenPhish phishing (80) — caught | 49 (61.3%) | **70 (87.5%)** |
| Hacker News legitimate (80) — wrongly flagged | 0 | 1 (`argusone.website`, score 47 vs cut-off 45) |
| Known legitimate incl. GitHub/PayPal/Netflix/LinkedIn login (14) — wrongly flagged | 0 | 0 |

Raw rows: `tests/e2e_report.json`.

### Regression tests (`tests/test_regression.py`, model alone)

PASS: feature contract, scheme/`www` invariance, API contract, synthetic patterns (9/9), real OpenPhish recall ≥ 70%.
**FAIL: known-legitimate ≥ 85%** — the model alone scores real login pages (`github.com/login`, `paypal.com/in/signin`, `netflix.com/login`, `linkedin.com/login`) as phishing. Real legitimate login URLs are rare in every available dataset, while "login" is common in phishing URLs. In the full pipeline these are correctly marked safe (risk 20–29) by the backend's official-domain and domain-age rules, but the threshold was deliberately **not** lowered to make the test pass.

### Remaining misses (full pipeline)

Lookalike ccTLD domains (`roblox.com.ml`, `roblox.com.bo`), leetspeak (`0ff1ce365.com`), brand-in-path on unrelated domains (`hameem.net/adobe.com/`), and shorteners (`shorturl.lt`, `1url.at`).

## 7. Commands

```bash
cd ml-service
# one-time: download PhiUSIIL (CC BY 4.0) into data/raw/phiusiil/
curl -L -o data/raw/phiusiil/phiusiil.zip "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
cd data/raw/phiusiil && unzip phiusiil.zip && cd ../../..

venv\Scripts\python.exe training\train_v2.py                 # -> model_candidates/v2/ (~3 min)
venv\Scripts\python.exe training\promote.py model_candidates\v2   # copy into model/ (keeps v1 file)
venv\Scripts\python.exe tests\test_regression.py              # model-level regression tests
venv\Scripts\python.exe tests\e2e_compare.py http://localhost:4500=current   # full pipeline
venv\Scripts\python.exe training\promote.py --rollback-v1      # restore v1 if needed
```

## 8. Code changes

| File | Change |
|---|---|
| `app/feature_extractor.py` | v2 features (normalised URL, new features, `has_https` removed); `features_to_vector` raises on missing names. v1 copy is in backups. |
| `app/predictor.py` | Loads model file/features/threshold from metadata; refuses mismatched models; `PHISHCATCHER_MODEL_DIR` override; threshold rescaling; new optional fields. |
| `app/schemas.py` | Optional `raw_probability_phishing`, `decision_threshold`, `risk_band`. Existing fields unchanged. |
| `training/train_v2.py`, `training/promote.py` | New (original `train.py` untouched). |
| `tests/test_regression.py`, `tests/e2e_compare.py` | New. |
| Node, React, extension, auth, history | **Unchanged** for v2. |

`risk_band: "uncertain"` (rescaled score 0.35–0.65) is returned so that a "legitimate" prediction near the threshold is not presented as safe. The Node backend already never relies on the ML label alone: it blends ML with URL, domain-age and content heuristics.
