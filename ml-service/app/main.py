import logging

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.feature_extractor import normalize_url
from app.predictor import ModelNotLoadedError, predictor
from app.schemas import HealthResponse, PredictRequest, PredictResponse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("phishcatcher-ml")

app = FastAPI(
    title="PhishCatcher ML Service",
    description="Random Forest phishing-URL classifier.",
    version="1.0.0",
)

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


def _is_scannable(url: str) -> bool:
    """Only web URLs with a real host get a verdict; anything else would be scored as an
    all-zero feature vector and misleadingly come back 'legitimate'."""
    raw = url.strip()
    if "://" in raw and not raw.lower().startswith(("http://", "https://")):
        return False
    try:
        host = normalize_url(raw)["hostname"]
    except ValueError:
        return False
    return "." in host or ":" in host


@app.post("/predict", response_model=PredictResponse)
def predict(request: PredictRequest):
    if not _is_scannable(request.url):
        raise HTTPException(status_code=422, detail="URL must be an http(s) address with a valid hostname.")
    try:
        result = predictor.predict(request.url)
    except ModelNotLoadedError as exc:
        logger.error(str(exc))
        raise HTTPException(status_code=503, detail="Model is not loaded.") from exc
    except Exception as exc:
        logger.exception("Prediction failed")
        raise HTTPException(status_code=500, detail="Prediction failed.") from exc

    return PredictResponse(**result)
