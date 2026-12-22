$ErrorActionPreference = "Stop"

$root = Get-Location
if (-not (Test-Path (Join-Path $root "backend\app\main.py"))) {
    throw "Run this script from the RAKSHAK-AI project root."
}

$files = @{}

$files["backend\app\modules\webshield\engine.py"] = @'
import ipaddress
import re
from urllib.parse import urlsplit

from backend.app.schemas.common import AnalysisResponse, ModuleName


SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "ow.ly", "buff.ly",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "click", "country", "gq", "tk", "work"
}


def _normalise_input(value: str) -> str:
    value = value.strip()
    if not value:
        return value
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        return "https://" + value
    return value


def analyze_url(content: str) -> AnalysisResponse:
    candidate = _normalise_input(content)

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"} or not hostname:
            raise ValueError("Unsupported or missing URL host.")

        # Accessing .port can raise ValueError for malformed port values.
        _ = parsed.port
    except ValueError:
        return AnalysisResponse(
            module=ModuleName.WEBSHIELD,
            status="COMPLETED",
            risk_level="REVIEW",
            indicators=["The submitted text could not be parsed as a valid HTTP or HTTPS URL."],
            explanation="The URL format is unclear, so its structure could not be assessed reliably.",
            limitations=[
                "No network request was made.",
                "A format check cannot determine whether a website is malicious."
            ],
            recommended_actions=[
                "Check the address carefully before opening it.",
                "If it claims to be from an organisation, navigate to that organisation's official site independently."
            ],
        )

    host = hostname.lower().rstrip(".")
    indicators: list[str] = []
    score = 0

    if scheme == "http":
        indicators.append("The URL uses HTTP rather than encrypted HTTPS.")
        score += 1

    try:
        ipaddress.ip_address(host)
        indicators.append("The URL uses an IP address instead of a domain name.")
        score += 3
    except ValueError:
        pass

    if host in SHORTENERS:
        indicators.append("The URL uses a link-shortening service, hiding its final destination.")
        score += 2

    if "xn--" in host:
        indicators.append("The domain contains punycode, which can be used for lookalike domain names.")
        score += 2

    if parsed.username is not None or parsed.password is not None:
        indicators.append("The URL contains user-information fields before the host, which can make addresses misleading.")
        score += 3

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        indicators.append("The domain uses a top-level domain that deserves additional scrutiny.")
        score += 1

    if len(host) > 50:
        indicators.append("The hostname is unusually long.")
        score += 1

    if score >= 5:
        risk_level = "SUSPICIOUS"
        explanation = (
            "Several URL-structure warning signs were found. This is not proof "
            "that the destination is malicious; verify it independently."
        )
    elif score >= 2:
        risk_level = "REVIEW"
        explanation = (
            "The URL has one or more features that deserve a closer look before "
            "you open it."
        )
    else:
        risk_level = "LOW_CONCERN"
        explanation = (
            "This structural check found few warning signs. It does not establish "
            "that the website is safe."
        )

    actions = [
        "Do not enter passwords, payment details or one-time codes unless you have independently verified the site.",
        "Compare the domain carefully with the organisation's official website.",
        "When in doubt, open the official app or type the known website address yourself.",
    ]

    return AnalysisResponse(
        module=ModuleName.WEBSHIELD,
        status="COMPLETED",
        risk_level=risk_level,
        confidence=None,
        indicators=indicators,
        explanation=explanation,
        limitations=[
            "The URL was analysed locally; no website was opened or contacted.",
            "This check does not use live threat-intelligence or reputation databases.",
            "A low-concern result does not guarantee that a URL or website is safe.",
            "URL structure alone cannot confirm ownership, page content or malicious behaviour.",
        ],
        recommended_actions=actions,
    )
'@

$files["backend\app\api\routes.py"] = @'
from fastapi import APIRouter

from backend.app.modules.scamshield.engine import analyze_message
from backend.app.modules.webshield.engine import analyze_url
from backend.app.schemas.common import (
    AnalysisRequest,
    AnalysisResponse,
    ModuleName,
)

router = APIRouter(prefix="/api/v1", tags=["Analysis"])


@router.post("/{module}/analyze", response_model=AnalysisResponse)
async def analyze_content(
    module: ModuleName,
    request: AnalysisRequest,
):
    if module == ModuleName.SCAMSHIELD:
        return analyze_message(request.content)

    if module == ModuleName.WEBSHIELD:
        return analyze_url(request.content)

    return AnalysisResponse(
        module=module,
        status="NOT_IMPLEMENTED",
        explanation=(
            f"{module.value} is connected to the API, but its analysis engine "
            "has not been implemented yet."
        ),
        limitations=[
            "No threat detection or security assessment has been performed."
        ],
        recommended_actions=[
            "Do not treat this response as a security assessment."
        ],
    )
'@

$files["tests\test_webshield.py"] = @'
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
'@

foreach ($relativePath in $files.Keys) {
    $fullPath = Join-Path $root $relativePath
    $directory = Split-Path $fullPath -Parent
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
    Set-Content -Path $fullPath -Value $files[$relativePath] -Encoding utf8
    Write-Host "Created/updated: $relativePath"
}

Write-Host ""
Write-Host "WebShield engine and tests are ready." -ForegroundColor Green
