"""Request and response schemas for the SentinelForge ML service."""
from typing import List, Optional

from pydantic import BaseModel, Field


DISCLAIMER = (
    "ML estimate only. A prediction does not prove that a vulnerability exists "
    "and does not replace human review."
)


class FindingInput(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    description: str = Field(default="", max_length=10000)
    category: str = Field(default="", max_length=300)
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    severity: Optional[str] = Field(default=None, max_length=20)
    has_evidence: bool = False
    source: Optional[str] = Field(default=None, max_length=60)


class TriageResponse(BaseModel):
    model_version: str
    predicted_category: str
    category_probability: float
    category_probabilities: dict
    priority: str
    priority_probabilities: dict
    risk_score: float
    is_anomaly: bool
    reasons: List[str]
    disclaimer: str = DISCLAIMER
    note: str = "Model estimate. Not proof of a vulnerability."


class Candidate(BaseModel):
    id: str
    title: str = ""
    text: str = Field(min_length=1, max_length=20000)


class SimilarRequest(BaseModel):
    candidates: List[Candidate] = Field(min_length=2, max_length=1000)
    threshold: float = Field(default=0.6, ge=0.0, le=1.0)


class DuplicatePair(BaseModel):
    first_id: str
    second_id: str
    first_title: str
    second_title: str
    similarity: float


class SimilarResponse(BaseModel):
    model_version: str
    candidates: int
    pairs: List[DuplicatePair]
    disclaimer: str = DISCLAIMER


class ModelInfo(BaseModel):
    model_version: str
    trained_at: str
    training_rows: int
    category_accuracy: float
    category_macro_f1: float
    priority_accuracy: float
    priority_macro_f1: float
    categories: List[str]
    priorities: List[str]
    disclaimer: str = DISCLAIMER
