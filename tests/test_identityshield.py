from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.modules.identityshield.engine import analyze_identity

client = TestClient(app)


def test_identityshield_detects_otp_request():
    result = analyze_identity(
        "Someone claiming to be bank support asks me to share your OTP."
    )
    assert result.status == "COMPLETED"
    assert result.risk_level in ["REVIEW", "SUSPICIOUS"]
    assert len(result.indicators) > 0


def test_identityshield_detects_impersonation():
    result = analyze_identity(
        "Someone created a fake account pretending to be me."
    )
    assert result.risk_level in ["REVIEW", "SUSPICIOUS"]


def test_identityshield_does_not_overflag_normal_text():
    result = analyze_identity(
        "I changed my profile picture and updated my account settings."
    )
    assert result.risk_level == "LOW_CONCERN"


def test_identityshield_api_endpoint():
    response = client.post(
        "/api/v1/identityshield/analyze",
        json={"content": "Someone is impersonating me."},
    )
    assert response.status_code == 200
    assert response.json()["module"] == "identityshield"
    assert response.json()["status"] == "COMPLETED"


def test_identityshield_warns_about_limitations():
    result = analyze_identity("Please verify your account immediately.")
    assert len(result.limitations) > 0
    assert len(result.recommended_actions) > 0