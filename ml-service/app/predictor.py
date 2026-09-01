"""
Prediction pipeline: URL -> feature extraction -> saved Random Forest ->
prediction + probability.

The model (and its metadata) is loaded ONCE at import time — never inside
the request handler — so `/predict` never retrains or reloads from disk on
each call. If the artifact is missing (model not trained yet), loading is
deferred to a clear error raised on first prediction rather than crashing
the whole API at startup.
"""

import json
from pathlib import Path
from typing import Optional

import joblib
import numpy as np

from app.feature_extractor import extract_feature_vector

MODEL_DIR = Path(__file__).resolve().parent.parent / "model"
MODEL_PATH = MODEL_DIR / "random_forest.joblib"
METADATA_PATH = MODEL_DIR / "metadata.json"


class ModelNotLoadedError(RuntimeError):
    """Raised when a prediction is requested but no trained model artifact exists yet."""


class Predictor:
    def __init__(self):
        self.model = None
        self.metadata = {}
        self._load()

    def _load(self):
        if MODEL_PATH.exists():
            self.model = joblib.load(MODEL_PATH)
        if METADATA_PATH.exists():
            with open(METADATA_PATH) as f:
                self.metadata = json.load(f)

    @property
    def is_loaded(self) -> bool:
        return self.model is not None

    @property
    def model_version(self) -> Optional[str]:
        return self.metadata.get("model_version")

    def predict(self, url: str) -> dict:
        if not self.is_loaded:
            raise ModelNotLoadedError(
                "No trained model found. Run `training/train.py` to produce "
                "model/random_forest.joblib before starting the API."
            )

        vector = extract_feature_vector(url)
        X = np.array([vector], dtype=float)

        proba = self.model.predict_proba(X)[0]
        classes = list(self.model.classes_)
        phishing_idx = classes.index(1) if 1 in classes else int(np.argmax(proba))
        probability_phishing = float(proba[phishing_idx])

        prediction = "phishing" if probability_phishing >= 0.5 else "legitimate"
        confidence = probability_phishing if prediction == "phishing" else 1.0 - probability_phishing

        return {
            "prediction": prediction,
            "probability": round(confidence, 4),
            "probability_phishing": round(probability_phishing, 4),
            "confidence": round(confidence, 4),
            "model_version": self.model_version or "unknown",
            # Global (not per-prediction) feature importances computed at
            # training time — cheap, deterministic, and good enough to
            # surface "why" without adding a SHAP dependency.
            "top_features": self.metadata.get("top_features", []),
        }


# Module-level singleton — imported once by main.py, shared across all requests.
predictor = Predictor()
