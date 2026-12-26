from fastapi.testclient import TestClient

from app.main import app


def test_health_and_model_info():
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "UP"

        info = client.get("/models/current")
        assert info.status_code == 200
        data = info.json()
        assert data["model_version"]
        assert data["training_rows"] >= 100
        assert 0.0 <= data["category_accuracy"] <= 1.0
        assert "Injection" in data["categories"]


def test_triage_returns_label_probabilities_and_reasons():
    payload = {
        "title": "SQL injection in login form",
        "description": "User input is concatenated into a database query. The parameter is injectable.",
        "category": "Injection",
        "cvss_score": 9.1,
        "severity": "CRITICAL",
        "has_evidence": True,
        "source": "ZAP",
    }
    with TestClient(app) as client:
        response = client.post("/predict/triage", json=payload)
        assert response.status_code == 200
        body = response.json()
        assert body["predicted_category"] in body["category_probabilities"]
        assert body["priority"] in ("LOW", "MEDIUM", "HIGH")
        assert 0.0 <= body["risk_score"] <= 10.0
        assert body["reasons"]
        assert "does not prove" in body["disclaimer"]
        assert body["model_version"]
        assert body["priority"] == "HIGH"


def test_triage_handles_missing_cvss_and_invalid_input():
    with TestClient(app) as client:
        response = client.post("/predict/triage", json={
            "title": "Missing Content-Security-Policy header",
            "description": "The response has no CSP header.",
        })
        assert response.status_code == 200
        body = response.json()
        assert any("neutral default" in r for r in body["reasons"])
        assert body["predicted_category"] == "Security Misconfiguration"

        bad = client.post("/predict/triage", json={"title": "", "cvss_score": 11})
        assert bad.status_code == 422


def test_duplicate_detection_finds_near_duplicates():
    candidates = [
        {"id": "a", "title": "Missing CSP header", "text": "Missing Content-Security-Policy header on login page"},
        {"id": "b", "title": "Missing CSP", "text": "Missing Content-Security-Policy header on the login page"},
        {"id": "c", "title": "SQL injection", "text": "SQL injection in the search parameter of the product API"},
    ]
    with TestClient(app) as client:
        response = client.post("/predict/similar", json={"candidates": candidates, "threshold": 0.5})
        assert response.status_code == 200
        pairs = response.json()["pairs"]
        ids = {(p["first_id"], p["second_id"]) for p in pairs}
        assert ("a", "b") in ids
        assert ("a", "c") not in ids
        assert all("disclaimer" not in p for p in pairs)


def test_models_endpoint_retrain_keeps_version_format():
    with TestClient(app) as client:
        response = client.post("/models/retrain")
        assert response.status_code == 200
        assert response.json()["model_version"].startswith("1.0.")
