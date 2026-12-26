"""SentinelForge ML service (FastAPI).

Run: uvicorn app.main:app --host 127.0.0.1 --port 8001
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import model as ml
from .schemas import (
    DISCLAIMER,
    FindingInput,
    ModelInfo,
    SimilarRequest,
    SimilarResponse,
    TriageResponse,
)

bundle: ml.Bundle | None = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global bundle
    bundle = ml.load_or_train()
    yield


app = FastAPI(title="SentinelForge ML Service", version="0.1.0", lifespan=lifespan)


def _bundle() -> ml.Bundle:
    global bundle
    if bundle is None:
        bundle = ml.load_or_train()
    return bundle


@app.get("/health")
def health() -> dict:
    return {"status": "UP", "service": "sentinelforge-ml"}


@app.get("/models/current", response_model=ModelInfo)
def current_model() -> dict:
    return _bundle().metadata


@app.post("/models/retrain", response_model=ModelInfo)
def retrain() -> dict:
    global bundle
    bundle = ml.train()
    ml.save(bundle)
    return bundle.metadata


@app.post("/predict/triage", response_model=TriageResponse)
def predict_triage(finding: FindingInput) -> dict:
    return ml.predict_triage(_bundle(), finding.model_dump())


@app.post("/predict/similar", response_model=SimilarResponse)
def predict_similar(request: SimilarRequest) -> dict:
    return ml.find_duplicates(
        _bundle(), [c.model_dump() for c in request.candidates], request.threshold
    )
