from typing import List, Optional

from pydantic import BaseModel, Field


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="The URL to classify.")


class FeatureImportance(BaseModel):
    name: str
    importance: float


class PredictResponse(BaseModel):
    prediction: str = Field(..., description='"legitimate" or "phishing"')
    probability: float = Field(..., description="Model's confidence in the predicted class, 0..1")

    probability_phishing: float = Field(
        ..., description="Phishing score 0..1, rescaled so the tuned decision threshold sits at 0.5"
    )
    confidence: float = Field(..., description="Alias of `probability` — confidence in the predicted class")
    raw_probability_phishing: Optional[float] = Field(None, description="Unscaled model probability of phishing")
    decision_threshold: Optional[float] = Field(None, description="Validation-tuned threshold on the raw probability")
    risk_band: Optional[str] = Field(
        None, description='"low", "uncertain" or "high" — "uncertain" must not be treated as safe'
    )
    model_version: str
    top_features: List[FeatureImportance] = []


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_version: Optional[str] = None
