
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
    assert any(
        "does not guarantee" in item.lower()
        for item in result.limitations
    )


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


def test_detects_brand_like_domain():
    result = analyze_url("https://paypal-secure-example.com")

    assert any(
        "brand name" in item.lower()
        for item in result.indicators
    )


def test_detects_brand_in_subdomain():
    result = analyze_url("https://paypal.example.org")

    assert any(
        "subdomain" in item.lower()
        for item in result.indicators
    )


def test_detects_many_subdomains():
    result = analyze_url("https://a.b.c.d.example.com")

    assert any(
        "subdomain levels" in item.lower()
        for item in result.indicators
    )


def test_detects_user_information_in_url():
    result = analyze_url("https://user:password@example.com")

    assert any(
        "user-information" in item.lower()
        for item in result.indicators
    )


def test_rejects_invalid_port():
    result = analyze_url("https://example.com:invalid")

    assert result.risk_level == "REVIEW"


def test_rejects_unsupported_scheme():
    result = analyze_url("ftp://example.com")

    assert result.risk_level == "REVIEW"


def test_rejects_excessively_long_input():
    result = analyze_url("https://example.com/" + "a" * 5000)

    assert result.risk_level == "REVIEW"


def test_clean_url_is_not_declared_safe():
    result = analyze_url("https://example.org")

    assert result.risk_level == "LOW_CONCERN"
    assert any(
        "does not guarantee" in item.lower()
        for item in result.limitations
    )
