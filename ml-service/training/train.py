"""
Trains the Random Forest phishing-URL classifier from scratch.

Pipeline:
    raw CSV (url, label) -> clean/dedupe -> data/dataset.csv
    -> feature extraction (app.feature_extractor, shared with prediction)
    -> train/test split -> RandomForestClassifier
    -> evaluation (accuracy/precision/recall/F1/confusion matrix,
       train-vs-test gap as an overfitting check)
    -> model/random_forest.joblib + model/metadata.json + model/metrics.json

Run from the ml-service/ directory:
    venv/Scripts/python.exe training/train.py
"""

import argparse
import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # so `app.feature_extractor` is importable when run as a script

from app.feature_extractor import FEATURE_NAMES, extract_feature_vector  # noqa: E402

LABEL_MAP = {"good": 0, "bad": 1}  # 0 = Legitimate, 1 = Phishing/malicious


def load_and_clean(raw_csv: Path) -> pd.DataFrame:
    """
    Parses the raw "url,label" CSV by splitting on the LAST comma rather
    than the first. A handful of source URLs contain unescaped literal
    commas (e.g. in query strings), which breaks a naive `split(",")` /
    `pandas.read_csv` — but the label field ("good"/"bad") never contains a
    comma, so `rpartition(",")` recovers every row correctly.
    """
    rows = []
    with open(raw_csv, encoding="utf-8", errors="replace") as f:
        reader = csv.reader([next(f)])  # header, unused
        for line in f:
            line = line.rstrip("\n\r")
            if not line:
                continue
            url, sep, label = line.rpartition(",")
            if not sep:
                continue
            url = url.strip()
            label = label.strip().lower()
            if not url or label not in LABEL_MAP:
                continue
            rows.append((url, LABEL_MAP[label]))

    df = pd.DataFrame(rows, columns=["url", "label"])
    before = len(df)
    df = df.drop_duplicates(subset="url").reset_index(drop=True)
    print(f"Loaded {before} rows, {len(df)} after de-duplication.")
    return df


def build_feature_matrix(urls: pd.Series) -> np.ndarray:
    t0 = time.time()
    vectors = [extract_feature_vector(u) for u in urls]
    print(f"Extracted features for {len(vectors)} URLs in {time.time() - t0:.1f}s")
    return np.array(vectors, dtype=float)


def evaluate(model, X, y, split_name: str) -> dict:
    preds = model.predict(X)
    metrics = {
        "accuracy": accuracy_score(y, preds),
        "precision": precision_score(y, preds, zero_division=0),
        "recall": recall_score(y, preds, zero_division=0),
        "f1": f1_score(y, preds, zero_division=0),
        "confusion_matrix": confusion_matrix(y, preds).tolist(),  # [[TN, FP], [FN, TP]]
    }
    print(f"\n--- {split_name} metrics ---")
    print(f"Accuracy:  {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall:    {metrics['recall']:.4f}")
    print(f"F1-score:  {metrics['f1']:.4f}")
    print(f"Confusion matrix [[TN, FP], [FN, TP]]: {metrics['confusion_matrix']}")
    print(classification_report(y, preds, target_names=["legitimate", "phishing"], zero_division=0))
    return metrics


def main():
    parser = argparse.ArgumentParser(description="Train the phishing-URL Random Forest model.")
    parser.add_argument("--raw-csv", default=str(ROOT / "data" / "raw" / "urls_raw.csv"))
    parser.add_argument("--dataset-out", default=str(ROOT / "data" / "dataset.csv"))
    parser.add_argument("--model-dir", default=str(ROOT / "model"))
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument("--n-estimators", type=int, default=300)
    parser.add_argument("--max-depth", type=int, default=20)
    parser.add_argument("--min-samples-leaf", type=int, default=2)
    parser.add_argument("--sample-size", type=int, default=None, help="Optionally subsample rows for a quick run.")
    parser.add_argument(
        "--class-weight",
        default="none",
        choices=["balanced", "none"],
        help="'none' (default) uses the natural class prior — better-calibrated probabilities, "
        "far fewer false positives on ordinary legitimate URLs (this is what's tracked in model/). "
        "'balanced' pushes recall higher at a steep cost to precision — see README for the comparison.",
    )
    args = parser.parse_args()

    print("=" * 70)
    print("PhishCatcher — Random Forest training")
    print("=" * 70)

    # 1) Load + clean --------------------------------------------------
    df = load_and_clean(Path(args.raw_csv))
    if args.sample_size and args.sample_size < len(df):
        df, _ = train_test_split(
            df, train_size=args.sample_size, random_state=args.random_state, stratify=df["label"]
        )
        df = df.reset_index(drop=True)
        print(f"Subsampled to {len(df)} rows.")

    class_counts = df["label"].value_counts().to_dict()
    print(f"Class balance -> legitimate(0): {class_counts.get(0, 0)}, phishing(1): {class_counts.get(1, 0)}")

    dataset_out = Path(args.dataset_out)
    dataset_out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(dataset_out, index=False)
    print(f"Saved cleaned dataset -> {dataset_out}")

    # 2) Feature extraction ---------------------------------------------
    X = build_feature_matrix(df["url"])
    y = df["label"].to_numpy()

    # 3) Train/test split -------------------------------------------------
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=args.random_state, stratify=y
    )
    print(f"\nTrain size: {len(X_train)}, Test size: {len(X_test)}")

    # 4) Train Random Forest ----------------------------------------------
    class_weight = None if args.class_weight == "none" else "balanced"
    model = RandomForestClassifier(
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        min_samples_leaf=args.min_samples_leaf,
        class_weight=class_weight,
        random_state=args.random_state,
        n_jobs=-1,
    )
    t0 = time.time()
    model.fit(X_train, y_train)
    print(f"\nTrained RandomForestClassifier in {time.time() - t0:.1f}s "
          f"(n_estimators={args.n_estimators}, max_depth={args.max_depth})")

    # 5) Evaluate + overfitting check --------------------------------------
    train_metrics = evaluate(model, X_train, y_train, "TRAIN")
    test_metrics = evaluate(model, X_test, y_test, "TEST")

    acc_gap = train_metrics["accuracy"] - test_metrics["accuracy"]
    overfitting_flag = acc_gap > 0.05
    print(f"\nTrain/test accuracy gap: {acc_gap:.4f} "
          f"{'(possible overfitting)' if overfitting_flag else '(looks healthy)'}")

    importances = sorted(
        zip(FEATURE_NAMES, model.feature_importances_.tolist()),
        key=lambda item: item[1],
        reverse=True,
    )
    print("\nTop 10 feature importances:")
    for name, importance in importances[:10]:
        print(f"  {name:<28} {importance:.4f}")

    # 6) Save model + metadata --------------------------------------------
    model_dir = Path(args.model_dir)
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / "random_forest.joblib"
    joblib.dump(model, model_path)
    print(f"\nSaved model -> {model_path}")

    metadata = {
        "model_version": f"rf-v1-{datetime.now(timezone.utc).strftime('%Y%m%d')}",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "feature_names": FEATURE_NAMES,
        "n_estimators": args.n_estimators,
        "max_depth": args.max_depth,
        "min_samples_leaf": args.min_samples_leaf,
        "class_weight": class_weight,
        "random_state": args.random_state,
        "dataset_size": len(df),
        "train_size": len(X_train),
        "test_size": len(X_test),
        "class_counts": {"legitimate": int(class_counts.get(0, 0)), "phishing": int(class_counts.get(1, 0))},
        "top_features": [{"name": n, "importance": round(v, 4)} for n, v in importances[:10]],
    }
    with open(model_dir / "metadata.json", "w") as f:
        json.dump(metadata, f, indent=2)

    metrics_out = {
        "train": {k: v for k, v in train_metrics.items()},
        "test": {k: v for k, v in test_metrics.items()},
        "train_test_accuracy_gap": acc_gap,
        "overfitting_flag": overfitting_flag,
    }
    with open(model_dir / "metrics.json", "w") as f:
        json.dump(metrics_out, f, indent=2)

    print(f"Saved metadata -> {model_dir / 'metadata.json'}")
    print(f"Saved metrics  -> {model_dir / 'metrics.json'}")
    print("\nDone.")


if __name__ == "__main__":
    main()
