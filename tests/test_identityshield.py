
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
    assert any("verification" in item.lower() for item in result.indicators)


def test_identityshield_detects_impersonation():
    result = analyze_identity(
        "Someone created a fake account pretending to be me."
    )

    assert result.risk_level in ["REVIEW", "SUSPICIOUS"]


def test_identityshield_detects_fake_support():
    result = analyze_identity(
        "Someone is pretending to be customer service."
    )

    assert result.risk_level in ["REVIEW", "SUSPICIOUS"]


def test_identityshield_detects_account_takeover():
    result = analyze_identity(
        "Someone changed my password and accessed my account."
    )

    assert result.risk_level in ["REVIEW", "SUSPICIOUS"]


def test_identityshield_detects_recovery_link():
    result = analyze_identity(
        "Click this link to recover your account."
    )

    assert result.risk_level in ["REVIEW", "SUSPICIOUS"]


def test_identityshield_detects_password_request():
    result = analyze_identity(
        "A stranger asked me to share my password."
    )

    assert result.risk_level in ["REVIEW", "SUSPICIOUS"]


def test_identityshield_detects_personal_information_request():
    result = analyze_identity(
        "The caller asked me to send my passport."
    )

    assert result.risk_level in ["REVIEW", "SUSPICIOUS"]


def test_identityshield_does_not_overflag_normal_text():
    result = analyze_identity(
        "I changed my profile picture and updated my account settings."
    )

    assert result.risk_level == "LOW_CONCERN"


def test_identityshield_does_not_flag_negated_otp_instruction():
    result = analyze_identity(
        "Never share your OTP or verification code with anyone."
    )

    assert result.risk_level == "LOW_CONCERN"


def test_identityshield_does_not_flag_negated_password_request():
    result = analyze_identity(
        "Official support will never ask you to share your password."
    )

    assert result.risk_level == "LOW_CONCERN"


def test_identityshield_reports_possible_impersonation():
    result = analyze_identity(
        "Someone is impersonating me using a fake account."
    )

    assert result.risk_level in ["REVIEW", "SUSPICIOUS"]
    assert any("impersonation" in item.lower() for item in result.indicators)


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


def test_identityshield_handles_empty_input():
    result = analyze_identity("")

    assert result.status == "COMPLETED"
    assert result.risk_level == "REVIEW"


def test_identityshield_handles_non_string_input():
    result = analyze_identity(None)

    assert result.status == "COMPLETED"
    assert result.risk_level == "REVIEW"


def test_identityshield_handles_oversized_input():
    result = analyze_identity("A" * 10001)

    assert result.status == "COMPLETED"
    assert result.risk_level == "REVIEW"
