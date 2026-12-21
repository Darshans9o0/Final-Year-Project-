"""PhishCatcher v2 training pipeline.

Sources (see training/DATASET_REPORT.md for licensing and rationale):
  - PhiUSIIL Phishing URL Dataset (UCI #967, CC BY 4.0): phishing URLs (label 0 there)
    and legitimate homepages (label 1 there). Only the raw URL column is used —
    its HTML/content features cannot be produced by app/feature_extractor.py.
  - faizann24 malicious-URL dataset (data/raw/urls_raw.csv): only the `good`
    rows, to add legitimate URLs *with paths*. Its `bad` rows mix malware/spam
    with phishing and are excluded unless --include-legacy-bad is passed.

Project convention: 1 = phishing, 0 = legitimate.

Splits are grouped by registered domain (or full hostname on shared free-hosting
suffixes) so the same site never appears in more than one split. Preprocessing
and threshold tuning only see train/validation; test and external sets are
scored once at the end.
"""
import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.feature_extractor import (  # noqa: E402
    FEATURE_NAMES,
    FEATURE_VERSION,
    extract_feature_vector,
    free_hosting_suffix,
    normalize_url,
    registered_domain,
)

PHIUSIIL_CSV = ROOT / "data" / "raw" / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv"
LEGACY_CSV = ROOT / "data" / "raw" / "urls_raw.csv"
OPENPHISH_TXT = ROOT / "data" / "external" / "openphish_feed_20261028.txt"
HN_CSV = ROOT / "data" / "external" / "hn_links_20261028.csv"


def load_phiusiil() -> pd.DataFrame:
    df = pd.read_csv(PHIUSIIL_CSV, usecols=["URL", "label"])
    df = df.rename(columns={"URL": "url"})
    # PhiUSIIL: 0 = phishing, 1 = legitimate -> invert to project convention.
    df["label"] = (df["label"] == 0).astype(int)
    df["source"] = "phiusiil"
    return df


def load_legacy(include_bad: bool) -> pd.DataFrame:
    rows = []
    with open(LEGACY_CSV, encoding="utf-8", errors="replace") as f:
        next(f)
        for line in f:
            url, sep, label = line.rstrip("\r\n").rpartition(",")
            label = label.strip().lower()
            if not sep or not url.strip():
                continue
            if label == "good":
                rows.append((url.strip(), 0))
            elif label == "bad" and include_bad:
                rows.append((url.strip(), 1))
    df = pd.DataFrame(rows, columns=["url", "label"])
    df["source"] = "legacy"
    return df


def load_external():
    phish = [line.strip() for line in open(OPENPHISH_TXT, encoding="utf-8") if line.strip()]
    legit = pd.read_csv(HN_CSV)["url"].dropna().astype(str).tolist()
    return (
        pd.DataFrame({"url": phish, "label": 1, "source": "openphish"}),
        pd.DataFrame({"url": legit, "label": 0, "source": "hackernews"}),
    )


def site_group(hostname: str) -> str:
    return hostname if free_hosting_suffix(hostname) else registered_domain(hostname)


def annotate(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    norm = df["url"].map(_safe_normalize)
    df["norm_key"] = norm.map(lambda n: n["core"].lower() if n else None)
    df["hostname"] = norm.map(lambda n: n["hostname"] if n else None)
    df = df[df["hostname"].notna() & (df["hostname"].str.len() > 0) & df["hostname"].str.contains(".", regex=False)]
    df["group"] = df["hostname"].map(site_group)
    return df


def _safe_normalize(url):
    try:
        return normalize_url(url) if isinstance(url, str) and url.strip() else None
    except ValueError:
        return None


def clean(df: pd.DataFrame, stats: dict) -> pd.DataFrame:
    stats["raw_rows"] = int(len(df))
    df = df[df["url"].notna()].copy()
    df["url"] = df["url"].astype(str).str.strip()
    df = df[(df["url"].str.len() > 3) & (df["url"].str.len() <= 2048) & ~df["url"].str.contains(r"\s", regex=True)]
    stats["after_basic_validation"] = int(len(df))

    df = df.drop_duplicates(subset=["url", "label"])
    stats["after_exact_dedup"] = int(len(df))

    df = annotate(df)
    stats["after_malformed_removed"] = int(len(df))

    conflicting = df.groupby("norm_key")["label"].nunique()
    conflicting_keys = set(conflicting[conflicting > 1].index)
    stats["conflicting_label_urls_removed"] = int(df["norm_key"].isin(conflicting_keys).sum())
    df = df[~df["norm_key"].isin(conflicting_keys)]

    df = df.drop_duplicates(subset="norm_key")
    stats["after_normalized_dedup"] = int(len(df))
    return df.reset_index(drop=True)


def featurize(urls) -> np.ndarray:
    t0 = time.time()
    X = np.array([extract_feature_vector(u) for u in urls], dtype=np.float32)
    print(f"  features for {len(X)} URLs in {time.time() - t0:.1f}s")
    return X


def metrics_at(y, scores, threshold) -> dict:
    y = np.asarray(y)
    preds = (scores >= threshold).astype(int)
    cm = confusion_matrix(y, preds, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    p, r, f, _ = precision_recall_fscore_support(y, preds, labels=[0, 1], zero_division=0)
    out = {
        "n": int(len(y)),
        "threshold": float(threshold),
        "accuracy": float((tp + tn) / max(1, len(y))),
        "legitimate": {"precision": float(p[0]), "recall": float(r[0]), "f1": float(f[0])},
        "phishing": {"precision": float(p[1]), "recall": float(r[1]), "f1": float(f[1])},
        "false_negative_rate": float(fn / max(1, fn + tp)),
        "false_positive_rate": float(fp / max(1, fp + tn)),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }
    if len(set(y)) == 2:
        out["roc_auc"] = float(roc_auc_score(y, scores))
        out["pr_auc"] = float(average_precision_score(y, scores))
    return out


def tune_threshold(y_val, scores, max_fpr: float) -> float:
    """Lowest threshold (=> highest phishing recall) whose validation FPR <= max_fpr."""
    legit_scores = np.sort(scores[np.asarray(y_val) == 0])
    if len(legit_scores) == 0:
        return 0.5
    allowed_fp = int(np.floor(max_fpr * len(legit_scores)))
    idx = len(legit_scores) - allowed_fp - 1
    threshold = float(legit_scores[idx]) + 1e-6 if idx >= 0 else 0.0
    return float(min(max(threshold, 0.05), 0.95))


def build_models(args):
    return {
        "random_forest": RandomForestClassifier(
            n_estimators=args.n_estimators,
            max_depth=args.max_depth,
            min_samples_leaf=args.min_samples_leaf,
            max_features="sqrt",
            class_weight="balanced_subsample",
            random_state=args.random_state,
            n_jobs=-1,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=400,
            learning_rate=0.08,
            max_leaf_nodes=63,
            l2_regularization=1.0,
            class_weight="balanced",
            early_stopping=True,
            validation_fraction=0.1,
            random_state=args.random_state,
        ),
    }


def print_block(name, m):
    cm = m["confusion_matrix"]
    print(
        f"  {name:<22} thr={m['threshold']:.3f}  phish P/R={m['phishing']['precision']:.3f}/{m['phishing']['recall']:.3f}"
        f"  legit P/R={m['legitimate']['precision']:.3f}/{m['legitimate']['recall']:.3f}"
        f"  FNR={m['false_negative_rate']:.3f} FPR={m['false_positive_rate']:.3f}"
        f"  ROC={m.get('roc_auc', float('nan')):.4f} PR={m.get('pr_auc', float('nan')):.4f}"
        f"  CM[tn={cm['tn']} fp={cm['fp']} fn={cm['fn']} tp={cm['tp']}]"
    )


def main():
    parser = argparse.ArgumentParser(description="Train the PhishCatcher v2 URL model.")
    parser.add_argument("--out-dir", default=str(ROOT / "model_candidates" / "v2"))
    parser.add_argument("--legacy-legit-sample", type=int, default=150000,
                        help="Max legacy `good` URLs to keep (limits dominance of 2016-era data).")
    parser.add_argument("--include-legacy-bad", action="store_true")
    parser.add_argument("--max-fpr", type=float, default=0.02, help="Validation FPR budget for threshold tuning.")
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--max-depth", type=int, default=28)
    parser.add_argument("--min-samples-leaf", type=int, default=2)
    parser.add_argument("--random-state", type=int, default=42)
    args = parser.parse_args()
    rng_state = args.random_state

    print("=" * 78)
    print(f"PhishCatcher v2 training (features {FEATURE_VERSION}, {len(FEATURE_NAMES)} features)")
    print("=" * 78)

    phiusiil = load_phiusiil()
    legacy = load_legacy(args.include_legacy_bad)
    stats = {
        "phiusiil_raw": {"rows": int(len(phiusiil)), "phishing": int(phiusiil.label.sum()),
                         "legitimate": int((phiusiil.label == 0).sum()),
                         "duplicate_urls": int(phiusiil.url.duplicated().sum())},
        "legacy_raw_used_rows": {"rows": int(len(legacy)), "phishing": int(legacy.label.sum()),
                                 "legitimate": int((legacy.label == 0).sum())},
    }

    legacy_clean_stats, phi_clean_stats = {}, {}
    legacy = clean(legacy, legacy_clean_stats)
    phiusiil = clean(phiusiil, phi_clean_stats)
    stats["legacy_cleaning"] = legacy_clean_stats
    stats["phiusiil_cleaning"] = phi_clean_stats

    legit_legacy = legacy[legacy.label == 0]
    if len(legit_legacy) > args.legacy_legit_sample:
        legit_legacy = legit_legacy.sample(args.legacy_legit_sample, random_state=rng_state)
    legacy = pd.concat([legit_legacy, legacy[legacy.label == 1]])

    df = pd.concat([phiusiil, legacy], ignore_index=True)
    combined_stats = {}
    df = clean(df[["url", "label", "source"]], combined_stats)
    stats["combined_cleaning"] = combined_stats

    ext_phish, ext_legit = load_external()
    ext = annotate(pd.concat([ext_phish, ext_legit], ignore_index=True)).drop_duplicates(subset="norm_key")
    # Keep the external sets truly unseen: drop any training site that appears in them.
    ext_groups = set(ext["group"])
    leaked = df["group"].isin(ext_groups)
    stats["training_rows_removed_overlapping_external_sites"] = int(leaked.sum())
    df = df[~leaked].reset_index(drop=True)

    stats["final"] = {
        "rows": int(len(df)),
        "phishing": int(df.label.sum()),
        "legitimate": int((df.label == 0).sum()),
        "unique_site_groups": int(df["group"].nunique()),
        "by_source": {f"{s}/{'phishing' if l else 'legitimate'}": int(n)
                      for (s, l), n in df.groupby(["source", "label"]).size().items()},
    }
    print(json.dumps(stats, indent=2))

    gss = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=rng_state)
    train_idx, rest_idx = next(gss.split(df, df["label"], df["group"]))
    rest = df.iloc[rest_idx]
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=rng_state)
    val_rel, test_rel = next(gss2.split(rest, rest["label"], rest["group"]))
    train, val, test = df.iloc[train_idx], rest.iloc[val_rel], rest.iloc[test_rel]
    assert not (set(train.group) & set(val.group)) and not (set(train.group) & set(test.group)) \
        and not (set(val.group) & set(test.group)), "site leakage across splits"
    split_stats = {name: {"rows": int(len(s)), "phishing": int(s.label.sum()), "legitimate": int((s.label == 0).sum())}
                   for name, s in [("train", train), ("validation", val), ("test", test)]}
    split_stats["external_openphish"] = {"rows": int((ext.source == "openphish").sum())}
    split_stats["external_hackernews"] = {"rows": int((ext.source == "hackernews").sum())}
    print("Splits:", json.dumps(split_stats))

    print("Extracting features...")
    X_train, X_val, X_test = featurize(train.url), featurize(val.url), featurize(test.url)
    X_ext = featurize(ext.url)
    y_train, y_val, y_test, y_ext = (train.label.to_numpy(), val.label.to_numpy(),
                                     test.label.to_numpy(), ext.label.to_numpy())

    results, fitted = {}, {}
    for name, model in build_models(args).items():
        t0 = time.time()
        model.fit(X_train, y_train)
        fit_s = time.time() - t0
        s_val = model.predict_proba(X_val)[:, 1]
        thr = tune_threshold(y_val, s_val, args.max_fpr)
        s_train = model.predict_proba(X_train)[:, 1]
        s_test = model.predict_proba(X_test)[:, 1]
        s_ext = model.predict_proba(X_ext)[:, 1]
        ext_ph, ext_lg = ext.source.to_numpy() == "openphish", ext.source.to_numpy() == "hackernews"
        res = {
            "fit_seconds": round(fit_s, 1),
            "tuned_threshold": thr,
            "train": metrics_at(y_train, s_train, thr),
            "validation": metrics_at(y_val, s_val, thr),
            "validation_at_0.5": metrics_at(y_val, s_val, 0.5),
            "test": metrics_at(y_test, s_test, thr),
            "test_at_0.5": metrics_at(y_test, s_test, 0.5),
            "external_combined": metrics_at(y_ext, s_ext, thr),
            "external_openphish_recall": float((s_ext[ext_ph] >= thr).mean()),
            "external_hackernews_fpr": float((s_ext[ext_lg] >= thr).mean()),
        }
        results[name], fitted[name] = res, model
        print(f"\n[{name}] fit {fit_s:.1f}s, tuned threshold {thr:.3f}")
        for block in ["train", "validation", "test", "test_at_0.5", "external_combined"]:
            print_block(block, res[block])
        print(f"  external OpenPhish recall={res['external_openphish_recall']:.3f}  "
              f"HN false-positive rate={res['external_hackernews_fpr']:.3f}")

    best = max(results, key=lambda n: results[n]["validation"]["pr_auc"])
    print(f"\nSelected by validation PR-AUC: {best}")
    model = fitted[best]

    if best == "random_forest":
        importances = model.feature_importances_.tolist()
    else:
        from sklearn.inspection import permutation_importance
        sub = np.random.RandomState(rng_state).choice(len(X_val), size=min(20000, len(X_val)), replace=False)
        pi = permutation_importance(model, X_val[sub], y_val[sub], scoring="average_precision",
                                    n_repeats=3, random_state=rng_state, n_jobs=1)
        importances = np.clip(pi.importances_mean, 0, None).tolist()
    total = sum(importances) or 1.0
    top = sorted(zip(FEATURE_NAMES, [v / total for v in importances]), key=lambda x: x[1], reverse=True)[:10]

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    model_file = out_dir / "model.joblib"
    joblib.dump(model, model_file, compress=3)
    version = f"{'rf' if best == 'random_forest' else 'hgb'}-v2-{datetime.now(timezone.utc).strftime('%Y%m%d')}"

    metadata = {
        "model_version": version,
        "model_type": type(model).__name__,
        "model_file": model_file.name,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "feature_version": FEATURE_VERSION,
        "feature_names": FEATURE_NAMES,
        "label_mapping": {"0": "legitimate", "1": "phishing"},
        "decision_threshold": results[best]["tuned_threshold"],
        "threshold_policy": f"lowest threshold with validation FPR <= {args.max_fpr}",
        "params": {k: v for k, v in model.get_params().items() if isinstance(v, (int, float, str, type(None)))},
        "training_args": vars(args),
        "dataset_stats": stats,
        "split_stats": split_stats,
        "top_features": [{"name": n, "importance": round(v, 4)} for n, v in top],
        "model_size_mb": round(model_file.stat().st_size / 1e6, 1),
    }
    with open(out_dir / "metadata.json", "w") as f:
        json.dump(metadata, f, indent=2)
    with open(out_dir / "metrics.json", "w") as f:
        json.dump({"selected_model": best, "models": results}, f, indent=2)

    split_dir = out_dir / "splits"
    split_dir.mkdir(exist_ok=True)
    for name, s in [("train", train), ("validation", val), ("test", test), ("external", ext)]:
        s[["url", "label", "source", "group"]].to_csv(split_dir / f"{name}.csv", index=False)

    print(f"\nSaved {model_file} ({metadata['model_size_mb']} MB), metadata.json, metrics.json, splits/")


if __name__ == "__main__":
    main()
