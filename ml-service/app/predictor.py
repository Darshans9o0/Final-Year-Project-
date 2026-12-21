import json
import os
from pathlib import Path
from typing import Optional

import joblib
import numpy as np

from app.feature_extractor import FEATURE_NAMES, FEATURE_VERSION, extract_feature_vector

MODEL_DIR = Path(os.environ.get("PHISHCATCHER_MODEL_DIR") or Path(__file__).resolve().parent.parent / "model")
METADATA_PATH = MODEL_DIR / "metadata.json"
DEFAULT_MODEL_FILE = "random_forest.joblib"

UNCERTAIN_BAND = (0.35, 0.65)


class ModelNotLoadedError(RuntimeError):
    pass


class Predictor:
    def __init__(self, model_dir: Path = MODEL_DIR):
        self.model_dir = Path(model_dir)
        self.model = None
        self.metadata = {}
        self.feature_names = FEATURE_NAMES
        self.threshold = 0.5
        self.load_error = None
        try:
            self._load()
        except Exception as exc:
            self.model = None
            self.load_error = str(exc)

    def _load(self):
        metadata_path = self.model_dir / "metadata.json"
        if metadata_path.exists():
            with open(metadata_path) as f:
                self.metadata = json.load(f)

        model_path = self.model_dir / self.metadata.get("model_file", DEFAULT_MODEL_FILE)
        if not model_path.exists():
            return

        names = self.metadata.get("feature_names") or FEATURE_NAMES
        version = self.metadata.get("feature_version")
        if version and version != FEATURE_VERSION:
            raise RuntimeError(
                f"Model was trained with feature_version={version!r} but the extractor is "
                f"{FEATURE_VERSION!r}; retrain or restore the matching extractor."
            )
        missing = [n for n in names if n not in FEATURE_NAMES]
        if missing:
            raise RuntimeError(f"Model expects features the extractor does not produce: {missing}")

        self.model = joblib.load(model_path)
        n_model = getattr(self.model, "n_features_in_", len(names))
        if n_model != len(names):
            raise RuntimeError(f"Model expects {n_model} features but metadata lists {len(names)}.")

        self.feature_names = names
        self.threshold = float(self.metadata.get("decision_threshold", 0.5))

    @property
    def is_loaded(self) -> bool:
        return self.model is not None

    @property
    def model_version(self) -> Optional[str]:
        return self.metadata.get("model_version")

    def _decision_score(self, raw: float) -> float:
        """Rescale the raw probability so the tuned threshold maps to 0.5.

        Downstream consumers (Node risk engine) treat probability_phishing >= 0.5
        as phishing and blend it into a 0-100 score, so this keeps them consistent
        with the validation-tuned threshold without changing their code.
        """
        t = min(max(self.threshold, 1e-6), 1 - 1e-6)
        if raw < t:
            return 0.5 * raw / t
        return 0.5 + 0.5 * (raw - t) / (1 - t)

    def predict_batch(self, urls):
        X = np.array([extract_feature_vector(u, self.feature_names) for u in urls], dtype=np.float32)
        proba = self.model.predict_proba(X)
        classes = list(self.model.classes_)
        return proba[:, classes.index(1)]

    def predict(self, url: str) -> dict:
        if not self.is_loaded:
            raise ModelNotLoadedError(
                self.load_error
                or "No trained model found. Run `training/train_v2.py` and promote a candidate "
                "into model/ before starting the API."
            )

        raw = float(self.predict_batch([url])[0])
        probability_phishing = self._decision_score(raw)

        prediction = "phishing" if probability_phishing >= 0.5 else "legitimate"
        confidence = probability_phishing if prediction == "phishing" else 1.0 - probability_phishing

        if probability_phishing >= UNCERTAIN_BAND[1]:
            risk_band = "high"
        elif probability_phishing >= UNCERTAIN_BAND[0]:
            risk_band = "uncertain"
        else:
            risk_band = "low"

        return {
            "prediction": prediction,
            "probability": round(confidence, 4),
            "probability_phishing": round(probability_phishing, 4),
            "confidence": round(confidence, 4),
            "raw_probability_phishing": round(raw, 4),
            "decision_threshold": round(self.threshold, 4),
            "risk_band": risk_band,
            "model_version": self.model_version or "unknown",
            "top_features": self.metadata.get("top_features", []),
        }


predictor = Predictor()
