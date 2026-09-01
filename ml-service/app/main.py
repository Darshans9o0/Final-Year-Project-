"""
FastAPI service exposing the phishing-URL Random Forest model.

    POST /predict   { "url": "https://example.com" } -> prediction + probability
    GET  /health     liveness + whether the model is actually loaded

Run:
    venv/Scripts/uvicorn.exe app.main:app --host 0.0.0.0 --port 8000
"""

import logging

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.predictor import ModelNotLoadedError, predictor
from app.schemas import HealthResponse, PredictRequest, PredictResponse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("phishcatcher-ml")

app = FastAPI(
    title="PhishCatcher ML Service",
    description="Random Forest phishing-URL classifier.",
    version="1.0.0",
)

# Independent service — CORS wide open for now since only the Node.js
# backend (not the browser) is expected to call this directly.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.get("/health", response_model=HealthResponse)
def health():
    return HealthResponse(
        status="ok",
        model_loaded=predictor.is_loaded,
        model_version=predictor.model_version,
    )


@app.post("/predict", response_model=PredictResponse)
def predict(request: PredictRequest):
    try:
        result = predictor.predict(request.url)
    except ModelNotLoadedError as exc:
        logger.error(str(exc))
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:  # feature extraction/prediction should not throw, but never 500 silently
        logger.exception("Prediction failed for URL: %s", request.url)
        raise HTTPException(status_code=500, detail=f"Prediction failed: {exc}") from exc

    return PredictResponse(**result)
