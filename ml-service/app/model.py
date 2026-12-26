"""Model training, persistence, and inference for the SentinelForge ML service.

Two classifiers are trained from the bundled synthetic dataset:
- a category classifier (TF-IDF + logistic regression)
- a priority classifier (TF-IDF + numeric features + random forest)

An isolation forest flags unusual findings. Duplicate detection uses TF-IDF cosine similarity.
All outputs are estimates and explanations, never proof of a vulnerability.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import hstack
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT / "data" / "training_findings.csv"
ARTIFACT_DIR = ROOT / ".artifacts"
MODEL_PATH = ARTIFACT_DIR / "model.joblib"
META_PATH = ARTIFACT_DIR / "metadata.json"

PRIORITY_ORDER = ["LOW", "MEDIUM", "HIGH"]
PRIORITY_WEIGHTS = {"LOW": 2.0, "MEDIUM": 6.0, "HIGH": 10.0}
IMPORTANT_WORDS = (
    "injection", "cors", "cookie", "secure", "httponly", "jwt", "password", "auth",
    "admin", "trace", "debug", "spoof", "exploit", "xss", "script", "credential",
    "csp", "clickjacking", "idor", "access", "token", "none", "missing",
)
TOKEN_RE = re.compile(r"[a-z0-9_\-]+")


def _text_of(title: str, description: str, category: str) -> str:
    return f"{title} {description} {category}".lower()


def _num_features(cvss: Optional[float], has_evidence: bool) -> List[float]:
    return [float(cvss) if cvss is not None else 5.0, 1.0 if has_evidence else 0.0]


@dataclass
class Bundle:
    category_vectorizer: TfidfVectorizer
    category_model: LogisticRegression
    priority_vectorizer: TfidfVectorizer
    priority_model: RandomForestClassifier
    scaler: StandardScaler
    anomaly_model: IsolationForest
    similarity_vectorizer: TfidfVectorizer
    categories: List[str]
    metadata: Dict[str, Any]


def train(data_path: Path = DATA_PATH) -> Bundle:
    frame = pd.read_csv(data_path)
    frame["text"] = [
        _text_of(str(t), str(d), str(c))
        for t, d, c in zip(frame["title"], frame["description"], frame["category"])
    ]
    frame["cvss_filled"] = frame["cvss_score"].fillna(5.0).astype(float)
    frame["has_evidence_num"] = frame["has_evidence"].astype(float)

    train_df, test_df = train_test_split(
        frame, test_size=0.25, random_state=42, stratify=frame["label_category"]
    )

    # Category classifier
    category_vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=2500, sublinear_tf=True)
    x_train_cat = category_vectorizer.fit_transform(train_df["text"])
    x_test_cat = category_vectorizer.transform(test_df["text"])
    category_model = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)
    category_model.fit(x_train_cat, train_df["label_category"])
    cat_pred = category_model.predict(x_test_cat)
    category_accuracy = float(accuracy_score(test_df["label_category"], cat_pred))
    category_macro_f1 = float(f1_score(test_df["label_category"], cat_pred, average="macro"))

    # Duplicate similarity vectorizer fitted on all training text
    similarity_vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=3000, sublinear_tf=True)
    similarity_vectorizer.fit(frame["text"])

    # Priority classifier
    priority_vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=2000, sublinear_tf=True)
    x_train_prio = priority_vectorizer.fit_transform(train_df["text"])
    x_test_prio = priority_vectorizer.transform(test_df["text"])
    scaler = StandardScaler()
    num_train = scaler.fit_transform(train_df[["cvss_filled", "has_evidence_num"]])
    num_test = scaler.transform(test_df[["cvss_filled", "has_evidence_num"]])
    combined_train = hstack([x_train_prio, num_train]).tocsr()
    combined_test = hstack([x_test_prio, num_test]).tocsr()
    priority_model = RandomForestClassifier(
        n_estimators=150, max_depth=8, class_weight="balanced", random_state=42, n_jobs=1
    )
    priority_model.fit(combined_train, train_df["label_priority"])
    prio_pred = priority_model.predict(combined_test)
    priority_accuracy = float(accuracy_score(test_df["label_priority"], prio_pred))
    priority_macro_f1 = float(f1_score(test_df["label_priority"], prio_pred, average="macro"))

    # Anomaly detector on numeric features
    anomaly_features = frame[["cvss_filled", "has_evidence_num"]].copy()
    anomaly_features["text_length"] = frame["text"].str.len()
    anomaly_features["keyword_count"] = frame["text"].apply(lambda t: sum(w in t for w in IMPORTANT_WORDS))
    anomaly_model = IsolationForest(n_estimators=100, contamination=0.08, random_state=42)
    anomaly_model.fit(anomaly_features)

    trained_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    version = "1.0." + datetime.now(timezone.utc).strftime("%Y%m%d%H%M")
    metadata = {
        "model_version": version,
        "trained_at": trained_at,
        "training_rows": int(len(frame)),
        "category_accuracy": round(category_accuracy, 4),
        "category_macro_f1": round(category_macro_f1, 4),
        "priority_accuracy": round(priority_accuracy, 4),
        "priority_macro_f1": round(priority_macro_f1, 4),
        "categories": sorted(str(c) for c in frame["label_category"].unique()),
        "priorities": PRIORITY_ORDER,
        "disclaimer": "ML estimate only. A prediction does not prove that a vulnerability exists.",
    }
    return Bundle(
        category_vectorizer=category_vectorizer,
        category_model=category_model,
        priority_vectorizer=priority_vectorizer,
        priority_model=priority_model,
        scaler=scaler,
        anomaly_model=anomaly_model,
        similarity_vectorizer=similarity_vectorizer,
        categories=metadata["categories"],
        metadata=metadata,
    )


def save(bundle: Bundle) -> None:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, MODEL_PATH)
    META_PATH.write_text(json.dumps(bundle.metadata, indent=2), encoding="utf-8")


def load_or_train() -> Bundle:
    if MODEL_PATH.exists() and META_PATH.exists():
        # Fit text similarity on all rows to get a stable vectorizer for duplicates.
        bundle: Bundle = joblib.load(MODEL_PATH)
        bundle.metadata = json.loads(META_PATH.read_text(encoding="utf-8"))
        return bundle
    bundle = train()
    save(bundle)
    return bundle


def _top_category_tokens(bundle: Bundle, text: str, predicted: str, limit: int = 4) -> List[str]:
    classes = list(bundle.category_model.classes_)
    if predicted not in classes:
        return []
    index = classes.index(predicted)
    weights = bundle.category_model.coef_[index]
    vector = bundle.category_vectorizer.transform([text])
    row = vector.tocoo()
    scored: List[Tuple[float, str]] = []
    for col, value in zip(row.col, row.data):
        word = bundle.category_vectorizer.get_feature_names_out()[col]
        if word.isalpha() and len(word) > 2:
            scored.append((float(value * weights[col]), str(word)))
    scored.sort(reverse=True)
    seen = set()
    result = []
    for score, word in scored:
        if score > 0 and word not in seen:
            seen.add(word)
            result.append(word)
        if len(result) >= limit:
            break
    return result


def _keywords(text: str, limit: int = 4) -> List[str]:
    words = TOKEN_RE.findall(text)
    found: List[str] = []
    for word in words:
        if word in IMPORTANT_WORDS and word not in found:
            found.append(word)
        if len(found) >= limit:
            break
    return found


def predict_triage(bundle: Bundle, finding: Dict[str, Any]) -> Dict[str, Any]:
    title = str(finding.get("title", ""))
    description = str(finding.get("description", ""))
    category = str(finding.get("category", "") or "")
    text = _text_of(title, description, category)
    cvss = finding.get("cvss_score")
    cvss_value: Optional[float] = float(cvss) if cvss is not None else None
    has_evidence = bool(finding.get("has_evidence", False))

    cat_vector = bundle.category_vectorizer.transform([text])
    cat_proba = bundle.category_model.predict_proba(cat_vector)[0]
    cat_classes = list(bundle.category_model.classes_)
    best_cat_index = int(np.argmax(cat_proba))
    predicted_category = str(cat_classes[best_cat_index])
    category_probability = float(cat_proba[best_cat_index])
    category_probabilities = {
        str(c): round(float(p), 4) for c, p in zip(cat_classes, cat_proba)
    }

    prio_vector = bundle.priority_vectorizer.transform([text])
    num = bundle.scaler.transform([_num_features(cvss_value, has_evidence)])
    combined = hstack([prio_vector, num]).tocsr()
    prio_proba = bundle.priority_model.predict_proba(combined)[0]
    prio_classes = [str(c) for c in bundle.priority_model.classes_]
    proba_map = {c: float(p) for c, p in zip(prio_classes, prio_proba)}
    predicted_priority = max(proba_map, key=proba_map.get)
    priority_probabilities = {p: round(proba_map.get(p, 0.0), 4) for p in PRIORITY_ORDER}

    model_score = sum(PRIORITY_WEIGHTS[p] * proba_map.get(p, 0.0) for p in PRIORITY_ORDER)
    cvss_component = cvss_value if cvss_value is not None else 5.0
    risk_score = round(float(0.6 * model_score + 0.4 * cvss_component), 2)

    cvss_filled = cvss_value if cvss_value is not None else 5.0
    anomaly_row = np.array([[
        cvss_filled,
        1.0 if has_evidence else 0.0,
        float(len(text)),
        float(sum(w in text for w in IMPORTANT_WORDS)),
    ]])
    is_anomaly = bool(bundle.anomaly_model.predict(anomaly_row)[0] == -1)

    tokens = _top_category_tokens(bundle, text, predicted_category)
    keywords = _keywords(text)
    reasons: List[str] = [
        f"Category '{predicted_category}' is estimated from text features "
        f"(probability {category_probability:.2f}).",
        f"Priority '{predicted_priority}' is estimated from the text and from "
        f"CVSS {cvss_component:.1f} and evidence flag {has_evidence}.",
        f"Risk score {risk_score} is a weighted blend: 60% model estimate + 40% CVSS input.",
    ]
    if tokens:
        reasons.append("Text terms that support the category estimate: " + ", ".join(tokens) + ".")
    if keywords:
        reasons.append("Risk-related terms found in the finding: " + ", ".join(keywords) + ".")
    if cvss_value is None:
        reasons.append("CVSS was not provided. The model used a neutral default of 5.0. Add a CVSS score for a better estimate.")
    if is_anomaly:
        reasons.append("Anomaly detector flagged this finding as unusual compared with training data. Review it manually.")
    important = bundle.priority_model.feature_importances_
    reasons.append(
        f"Random forest node importance: {important.sum():.2f} total across text and numeric features."
    )
    return {
        "model_version": bundle.metadata["model_version"],
        "predicted_category": predicted_category,
        "category_probability": round(category_probability, 4),
        "category_probabilities": category_probabilities,
        "priority": predicted_priority,
        "priority_probabilities": priority_probabilities,
        "risk_score": risk_score,
        "is_anomaly": is_anomaly,
        "reasons": reasons,
        "disclaimer": "ML estimate only. A prediction does not prove that a vulnerability exists "
                      "and does not replace human review.",
        "note": "Model estimate. Not proof of a vulnerability.",
    }


def find_duplicates(bundle: Bundle, candidates: List[Dict[str, str]], threshold: float) -> Dict[str, Any]:
    texts = [str(c.get("text", "")) for c in candidates]
    matrix = bundle.similarity_vectorizer.transform(texts)
    similarity = (matrix @ matrix.T).toarray()
    pairs: List[Dict[str, Any]] = []
    for i in range(len(candidates)):
        for j in range(i + 1, len(candidates)):
            score = float(similarity[i, j])
            if score >= threshold:
                pairs.append({
                    "first_id": str(candidates[i]["id"]),
                    "second_id": str(candidates[j]["id"]),
                    "first_title": str(candidates[i].get("title", "")),
                    "second_title": str(candidates[j].get("title", "")),
                    "similarity": round(score, 4),
                })
    pairs.sort(key=lambda p: p["similarity"], reverse=True)
    return {
        "model_version": bundle.metadata["model_version"],
        "candidates": len(candidates),
        "pairs": pairs[:200],
        "disclaimer": "Duplicate similarity is a text estimate. Confirm each pair manually.",
    }
