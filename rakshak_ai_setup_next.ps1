$ErrorActionPreference = "Stop"

$root = Get-Location
if (-not (Test-Path (Join-Path $root "backend\app\main.py"))) {
    throw "Run this script from the RAKSHAK-AI project root (the folder containing backend\app\main.py)."
}

$files = @{}

$files["backend\app\schemas\common.py"] = @'
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class ModuleName(str, Enum):
    SCAMSHIELD = "scamshield"
    WEBSHIELD = "webshield"
    APPSHIELD = "appshield"
    CYBERSHIELD = "cybershield"
    IDENTITYSHIELD = "identityshield"


class AnalysisRequest(BaseModel):
    content: str = Field(
        min_length=1,
        max_length=10000,
        description="Content voluntarily submitted by the user for analysis.",
    )


class AnalysisResponse(BaseModel):
    module: ModuleName
    status: Literal["NOT_IMPLEMENTED", "COMPLETED"]
    risk_level: Literal["LOW_CONCERN", "REVIEW", "SUSPICIOUS"] | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    indicators: list[str] = Field(default_factory=list)
    explanation: str
    limitations: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
'@

$files["backend\app\modules\scamshield\engine.py"] = @'
import re

from backend.app.schemas.common import AnalysisResponse, ModuleName


RULES = [
    (
        "urgent_language",
        re.compile(r"\b(urgent|immediately|act now|within \d+ minutes|account will be blocked)\b", re.I),
        "The message uses urgency or pressure to push a quick decision.",
        2,
    ),
    (
        "credential_request",
        re.compile(r"\b(password| passcode|login details| PIN| CVV| OTP|one[- ]time password)\b", re.I),
        "The message refers to passwords, PINs, CVVs or one-time codes.",
        4,
    ),
    (
        "payment_request",
        re.compile(r"\b(send money|transfer money|pay now|make a payment|upi|bank transfer)\b", re.I),
        "The message asks for a payment or money transfer.",
        2,
    ),
    (
        "prize_or_reward",
        re.compile(r"\b(you have won|winner|claim your prize|free gift|lottery)\b", re.I),
        "The message makes an unexpected prize or reward claim.",
        2,
    ),
    (
        "impersonation_language",
        re.compile(r"\b(official support|customer care|bank officer|police officer|government department)\b", re.I),
        "The sender appears to invoke an official organisation or support role.",
        1,
    ),
]

URL_PATTERN = re.compile(r"https?://[^\s<>\]\[\"']+", re.I)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"
}


def _url_indicators(text: str) -> list[tuple[str, int]]:
    findings = []
    for raw_url in URL_PATTERN.findall(text):
        candidate = raw_url.rstrip(".,;:!?)]}")
        host_match = re.match(r"https?://([^/:?#]+)", candidate, re.I)
        if not host_match:
            continue

        host = host_match.group(1).lower()
        if host.startswith("xn--") or ".xn--" in host:
            findings.append((
                "The URL contains an internationalised/punycode domain; verify the domain carefully.",
                2,
            ))
        if host in SHORTENERS:
            findings.append((
                "The URL uses a link-shortening service, so its final destination is not visible here.",
                2,
            ))
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            findings.append((
                "The URL uses a numeric IP address instead of a familiar domain name.",
                3,
            ))
    return findings


def analyze_message(content: str) -> AnalysisResponse:
    indicators: list[str] = []
    score = 0

    for _name, pattern, explanation, weight in RULES:
        if pattern.search(content):
            indicators.append(explanation)
            score += weight

    for explanation, weight in _url_indicators(content):
        indicators.append(explanation)
        score += weight

    if score >= 6:
        risk_level = "SUSPICIOUS"
        explanation = (
            "Several warning signs were found. Treat the message cautiously and "
            "verify the request through an independently obtained official channel."
        )
        actions = [
            "Do not share passwords, PINs, CVVs or one-time codes.",
            "Do not send money based only on this message.",
            "Contact the organisation using its official app, website or a known phone number.",
            "If you already shared sensitive information, contact your bank or service provider promptly.",
        ]
    elif score >= 2:
        risk_level = "REVIEW"
        explanation = (
            "One or more warning signs were found. The message needs independent "
            "verification before you act."
        )
        actions = [
            "Pause before clicking links, replying or making payments.",
            "Verify the sender and request through a separate trusted channel.",
            "Never share passwords, PINs, CVVs or one-time codes.",
        ]
    else:
        risk_level = "LOW_CONCERN"
        explanation = (
            "This basic check did not find the warning patterns it looks for. "
            "That does not prove the message is safe."
        )
        actions = [
            "Check the sender and context independently if anything feels unusual.",
            "Do not share passwords, PINs, CVVs or one-time codes.",
        ]

    return AnalysisResponse(
        module=ModuleName.SCAMSHIELD,
        status="COMPLETED",
        risk_level=risk_level,
        confidence=None,
        indicators=indicators,
        explanation=explanation,
        limitations=[
            "This is a preliminary rule-based check, not an AI verdict.",
            "The message and any URLs are not opened or checked against live threat databases.",
            "A low-concern result does not guarantee safety; new or subtle scams may be missed.",
        ],
        recommended_actions=actions,
    )
'@

$files["backend\app\api\routes.py"] = @'
from fastapi import APIRouter

from backend.app.modules.scamshield.engine import analyze_message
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

$files["backend\app\main.py"] = @'
from fastapi import FastAPI

from backend.app.api.routes import router

app = FastAPI(
    title="RAKSHAK-AI",
    description="Unified AI-Powered Digital Safety & Cybersecurity Ecosystem",
    version="0.3.0",
)

app.include_router(router)


@app.get("/")
async def home():
    return {
        "project": "RAKSHAK-AI",
        "status": "online",
        "message": "Your digital safety companion is starting up.",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "RAKSHAK-AI Backend",
    }
'@

$files["tests\test_scamshield.py"] = @'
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


def test_other_modules_are_explicitly_unimplemented():
    response = client.post(
        "/api/v1/webshield/analyze",
        json={"content": "https://example.com"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "NOT_IMPLEMENTED"


def test_empty_content_is_rejected():
    response = client.post(
        "/api/v1/scamshield/analyze",
        json={"content": ""},
    )
    assert response.status_code == 422
'@

$packageFiles = @(
    "backend\__init__.py",
    "backend\app\__init__.py",
    "backend\app\api\__init__.py",
    "backend\app\schemas\__init__.py",
    "backend\app\modules\__init__.py",
    "backend\app\modules\scamshield\__init__.py",
    "backend\app\modules\webshield\__init__.py",
    "backend\app\modules\appshield\__init__.py",
    "backend\app\modules\cybershield\__init__.py",
    "backend\app\modules\identityshield\__init__.py",
    "tests\__init__.py"
)

foreach ($relativePath in $packageFiles) {
    $fullPath = Join-Path $root $relativePath
    $directory = Split-Path $fullPath -Parent
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
    if (-not (Test-Path $fullPath)) {
        New-Item -ItemType File -Path $fullPath | Out-Null
    }
}

foreach ($relativePath in $files.Keys) {
    $fullPath = Join-Path $root $relativePath
    $directory = Split-Path $fullPath -Parent
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
    Set-Content -Path $fullPath -Value $files[$relativePath] -Encoding utf8
    Write-Host "Created/updated: $relativePath"
}

Write-Host ""
Write-Host "RAKSHAK-AI foundation and ScamShield files are ready." -ForegroundColor Green
Write-Host "Next: run the test command shown in the instructions."
