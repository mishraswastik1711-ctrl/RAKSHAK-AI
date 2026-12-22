from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.modules.webshield.engine import analyze_url

client = TestClient(app)


def test_webshield_flags_shortened_url():
    result = analyze_url("https://bit.ly/example")
    assert result.status == "COMPLETED"
    assert result.risk_level in {"REVIEW", "SUSPICIOUS"}
    assert any("shortening" in item.lower() for item in result.indicators)


def test_webshield_flags_http_and_ip_address():
    result = analyze_url("http://192.0.2.10/login")
    assert result.status == "COMPLETED"
    assert result.risk_level == "REVIEW"
    assert len(result.indicators) >= 2


def test_webshield_does_not_claim_safe_for_clean_url():
    result = analyze_url("https://example.com")
    assert result.risk_level == "LOW_CONCERN"
    assert any("does not guarantee" in item for item in result.limitations)


def test_webshield_endpoint():
    response = client.post(
        "/api/v1/webshield/analyze",
        json={"content": "https://bit.ly/example"},
    )
    assert response.status_code == 200
    assert response.json()["module"] == "webshield"
    assert response.json()["status"] == "COMPLETED"


def test_invalid_url_returns_review_not_server_error():
    result = analyze_url("not a valid URL with spaces")
    assert result.status == "COMPLETED"
    assert result.risk_level == "REVIEW"
