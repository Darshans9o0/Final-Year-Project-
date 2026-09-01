# PhishCatcher ML Service

Independent Python/FastAPI service that classifies a URL as phishing or
legitimate using a Random Forest trained on lexical/structural URL features.
Built from scratch — no pretrained model, no reference implementation.

```
URL → Feature Extraction → Random Forest → Prediction + Probability
```

This service is standalone for now: it does not talk to Node.js, React, or
the Chrome extension. It exposes `POST /predict` for the Node backend
(`Backend/src/services/mlService.js`) to call in a later step.

## Project structure

```
ml-service/
├── app/
│   ├── main.py              # FastAPI app: POST /predict, GET /health
│   ├── predictor.py         # loads the saved model once, runs predictions
│   ├── feature_extractor.py # URL -> feature vector (shared by train + predict)
│   └── schemas.py           # pydantic request/response models
├── model/
│   ├── random_forest.joblib # trained classifier
│   ├── metadata.json        # feature names, training config, top features
│   └── metrics.json         # accuracy/precision/recall/F1/confusion matrix
├── data/
│   ├── raw/urls_raw.csv     # original downloaded dataset (url,label)
│   └── dataset.csv          # cleaned/de-duplicated (url,label 0/1) used for training
├── training/
│   └── train.py             # the whole train/evaluate/save pipeline
├── tests/
│   ├── test_predictions.py  # curated legit/phishing/unseen URL evaluation
│   └── test_report.md       # generated report (false positives/negatives)
├── requirements.txt
└── README.md
```

## Setup

```bash
cd ml-service
python -m venv venv
venv\Scripts\pip install -r requirements.txt        # Windows
# source venv/bin/activate && pip install -r requirements.txt   # macOS/Linux
```

## 1–2. Dataset & feature extraction

**Dataset**: [`faizann24/Using-machine-learning-to-detect-malicious-URLs`](https://github.com/faizann24/Using-machine-learning-to-detect-malicious-URLs)
— ~420k URLs labeled `good`/`bad`. This is the standard, widely-cited
lexical URL dataset for this kind of project. Honest caveat: `bad` covers
malicious URLs broadly (phishing, malware, spam, defacement), not phishing
exclusively — there's no large, freely-downloadable, purely-phishing URL
list with this quality, so we treat `bad` as the phishing/malicious class
per the task's `0 = Legitimate / 1 = Phishing` convention.

**Cleaning** (`training/train.py::load_and_clean`): the raw CSV isn't fully
comma-escaped — a small number of URLs contain literal commas in query
strings, which breaks naive `split(",")`/`pandas.read_csv` parsing. We parse
by splitting on the **last** comma instead (the label field never contains
one), then drop duplicate URLs. Result: 411,244 clean rows (344,800
legitimate / 66,444 phishing — imbalanced ~84/16, handled via
`class_weight="balanced"`).

**Feature extraction** (`app/feature_extractor.py`) is a single pure
function, `extract_features(url) -> dict`, imported by both training and
the live API so they can never drift apart. 28 lexical/structural features:
URL/domain/path length, dot/hyphen/digit/special-char counts, subdomain
count, IP-as-host, `@` symbol, disguised double-slash redirects, HTTPS,
non-standard port, punycode, known shorteners, high-abuse TLDs, credential-lure
keywords, domain entropy, and more. It never raises — malformed input just
degrades to a zeroed/near-zero feature vector.

## 3. Train the model

```bash
venv\Scripts\python.exe training\train.py
```

This cleans the data, extracts features for all 411k URLs (~15-20s),
splits 80/20 train/test (stratified), trains a `RandomForestClassifier`
(`n_estimators=300, max_depth=20, class_weight="balanced"`), evaluates on
both splits, and saves `model/random_forest.joblib` +
`model/metadata.json` + `model/metrics.json`.

The train-vs-test accuracy gap is printed as an explicit overfitting check;
`max_depth`/`min_samples_leaf` are set specifically to keep the trees from
memorizing the training set. See `model/metrics.json` for the actual run's
numbers (accuracy, precision, recall, F1, confusion matrix for both splits).

**Results from the tracked run** (300 trees, max_depth=20, `class_weight=None`,
full 411k-row dataset): test accuracy **92.5%**, precision **0.93**,
recall **0.58**, F1 **0.72**, train/test accuracy gap **0.7%** (healthy —
see `model/metrics.json`).

That precision/recall balance was a deliberate choice, made after two
earlier attempts exposed a real problem — worth documenting since it's the
kind of thing "check for overfitting" doesn't catch:

1. **First attempt** used `class_weight="balanced"` to counter the dataset's
   ~84/16 legitimate/phishing imbalance: 90.8% test accuracy, recall 0.87,
   but precision only 0.67. Running it against real, well-known URLs
   (`tests/test_predictions.py`) exposed why — it flagged **13 of 18**
   ordinary legitimate URLs as phishing, including `google.com`,
   `github.com`, and `wikipedia.org`. `class_weight="balanced"` had pushed
   the decision boundary too aggressively toward "phishing," and the
   dataset's own skew compounded it: its "good" URLs are mostly bare,
   simple domains (~2011-era crawl), so any legitimate URL with a realistic
   modern path/query string looked structurally like the "bad" class to the
   model.
2. **Second attempt** dropped `class_weight` to the natural class prior
   (`None`) — precision jumped to 0.93 (recall fell to 0.58), and the
   real-URL false-positive count dropped from 13/18 to 5/13 on a similar
   check. This is what's tracked: for a tool whose job is to be trusted, a
   model that calls Google "phishing" is worse than one that's more
   conservative about which unfamiliar URLs it flags.
3. A follow-up experiment tried also dropping the whole-URL magnitude
   features (`url_length`, `path_length`, `num_slashes_url`, etc.) that
   seemed to be acting as the confound, keeping only domain-level and
   keyword/structure features — inconclusive; not pursued further to keep
   this deliverable on schedule. **Worth revisiting**: either re-run that
   ablation, or (better) retrain on a more balanced, modern dataset that
   includes legitimate URLs with realistic deep paths, since the root cause
   is the training corpus's age/composition, not the model configuration.

A quick comparison run at 150 trees/max_depth=12 (`class_weight="balanced"`)
shrank the model file 19x (15MB vs 284MB) but cost ~5 accuracy points and
~14 precision points on top of the above — not a trade worth making.

See `tests/test_report.md` for the full per-URL breakdown behind these
numbers.

> `model/random_forest.joblib` (~170MB) is **git-ignored** — it's over
> GitHub's 100MB push limit. Run `training/train.py` to regenerate it
> locally (`model/metadata.json` and `model/metrics.json`, the small
> summaries, stay tracked). Use Git LFS instead if you specifically want
> the binary versioned in the repo.

Useful flags: `--sample-size N` for a fast dry run, `--n-estimators`,
`--max-depth`, `--test-size`, `--random-state`.

## 4. Prediction pipeline

`app/predictor.py` loads the model + metadata **once**, at import time (a
module-level singleton), not per-request. `Predictor.predict(url)` runs the
same `extract_features` used in training, calls `model.predict_proba`, and
returns prediction + probability:

```python
from app.predictor import predictor
predictor.predict("https://example.com")
# {'prediction': 'legitimate', 'probability': 0.96, 'probability_phishing': 0.04, ...}
```

## 5. Run the API

```bash
venv\Scripts\uvicorn.exe app.main:app --host 0.0.0.0 --port 8000
```

```bash
curl -X POST http://localhost:8000/predict -H "Content-Type: application/json" -d "{\"url\": \"https://example.com\"}"
# {"prediction":"legitimate","probability":0.96,"probability_phishing":0.04,"confidence":0.96,"model_version":"rf-v1-...","top_features":[...]}
```

`GET /health` reports whether a trained model is actually loaded — useful
for the Node backend to fail fast/fall back cleanly instead of getting a
generic connection error.

Response fields are a superset of the task's required
`{prediction, probability}` — `probability_phishing`, `confidence`,
`model_version`, and `top_features` are included up front so
`Backend/src/services/mlService.js`'s existing contract needs no changes
when it's wired up next.

## 6. Testing

```bash
venv\Scripts\python.exe tests\test_predictions.py
```

Runs the loaded model against three curated lists — known-legitimate,
known-phishing-pattern (synthetic, not live malicious URLs), and unseen —
and writes `tests/test_report.md` with a per-URL pass/fail table plus an
explicit false-positive/false-negative breakdown.

## Notes / limitations

- The dataset's URLs mostly lack an explicit scheme, so the `has_https`
  feature has low variance in training and correspondingly low learned
  importance — a real-world limitation of this specific dataset, not a bug.
- `is_high_abuse_tld` / `is_shortener` / keyword lists are small manual
  lists (mirroring the equivalent Node.js heuristics), not exhaustive.
- No model retraining happens on API calls — `/predict` only loads the
  artifact already on disk. Re-run `training/train.py` to update it.
