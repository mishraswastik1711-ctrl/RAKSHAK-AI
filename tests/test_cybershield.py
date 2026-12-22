from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.modules.cybershield.engine import analyze_interaction


client = TestClient(app)


def test_direct_insult_is_flagged_for_review():
    result = analyze_interaction("You are worthless and pathetic.")
    assert result.status == "COMPLETED"
    assert result.risk_level in {"REVIEW", "SUSPICIOUS"}
    assert result.indicators


def test_threatening_and_coercive_language_is_high_concern():
    result = analyze_interaction("Do this or else. I will hurt you.")
    assert result.risk_level == "SUSPICIOUS"


def test_ordinary_disagreement_is_not_automatically_flagged():
    result = analyze_interaction("I disagree with your opinion, but I respect your choice.")
    assert result.risk_level == "LOW_CONCERN"


def test_empty_text_returns_review():
    result = analyze_interaction("")
    assert result.status == "COMPLETED"
    assert result.risk_level == "REVIEW"


def test_boundary_message_is_contextual_not_proof_of_harassment():
    result = analyze_interaction("Please stop contacting me.")
    assert result.status == "COMPLETED"
    assert any("boundary" in item.lower() for item in result.indicators)


def test_cybershield_api_endpoint():
    response = client.post(
        "/api/v1/cybershield/analyze",
        json={"content": "You are worthless and pathetic."},
    )
    assert response.status_code == 200
    assert response.json()["module"] == "cybershield"
    assert response.json()["status"] == "COMPLETED"
