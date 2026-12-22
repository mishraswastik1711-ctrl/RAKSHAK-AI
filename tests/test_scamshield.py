from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.modules.scamshield.engine import analyze_message

client = TestClient(app)


def test_scamshield_flags_otp_and_urgency():
    result = analyze_message(
        "URGENT: Your account will be blocked. Share your OTP immediately."
    )
    assert result.status == "COMPLETED"
    assert result.risk_level == "SUSPICIOUS"
    assert len(result.indicators) >= 2


def test_scamshield_low_concern_is_not_a_safety_guarantee():
    result = analyze_message("Hi, are we still meeting at 5?")
    assert result.risk_level == "LOW_CONCERN"
    assert any("does not guarantee safety" in item for item in result.limitations)


def test_api_scamshield_endpoint():
    response = client.post(
        "/api/v1/scamshield/analyze",
        json={"content": "URGENT: Send money now to claim your prize."},
    )
    assert response.status_code == 200
    assert response.json()["module"] == "scamshield"
    assert response.json()["status"] == "COMPLETED"


def test_identityshield_is_connected():
    response = client.post(
        "/api/v1/identityshield/analyze",
        json={"content": "Someone is pretending to be bank support and asking for my OTP."},
    )
    assert response.status_code == 200
    assert response.json()["module"] == "identityshield"
    assert response.json()["status"] == "COMPLETED"

def test_empty_content_is_rejected():
    response = client.post(
        "/api/v1/scamshield/analyze",
        json={"content": ""},
    )
    assert response.status_code == 422




