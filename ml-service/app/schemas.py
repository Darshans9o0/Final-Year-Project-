"""Pydantic request/response models for the FastAPI service."""

from typing import List, Optional

from pydantic import BaseModel, Field


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="The URL to classify.")


class FeatureImportance(BaseModel):
    name: str
    importance: float


class PredictResponse(BaseModel):
    # Core contract from the task spec.
    prediction: str = Field(..., description='"legitimate" or "phishing"')
    probability: float = Field(..., description="Model's confidence in the predicted class, 0..1")

    # Extra fields — superset kept for the upcoming Node.js integration
    # (src/services/mlService.js expects exactly these names).
    probability_phishing: float = Field(..., description="Raw model probability that the URL is phishing, 0..1")
    confidence: float = Field(..., description="Alias of `probability` — confidence in the predicted class")
    model_version: str
    top_features: List[FeatureImportance] = []


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_version: Optional[str] = None
