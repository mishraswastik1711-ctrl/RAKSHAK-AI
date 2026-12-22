$ErrorActionPreference = "Stop"
$root = Get-Location
$routesPath = Join-Path $root "backend\app\api\routes.py"
$moduleDir = Join-Path $root "backend\app\modules\cybershield"
$testsDir = Join-Path $root "tests"

if (-not (Test-Path $routesPath) -or -not (Test-Path (Join-Path $root "backend\app\schemas\common.py"))) {
    throw "Run this script from the RAKSHAK-AI project root."
}

New-Item -ItemType Directory -Force -Path $moduleDir | Out-Null
New-Item -ItemType Directory -Force -Path $testsDir | Out-Null

$engine = @'
import re

from backend.app.schemas.common import AnalysisResponse, ModuleName


PATTERNS = [
    (
        "direct harassment",
        re.compile(r"\b(?:you are|you're)\s+(?:worthless|pathetic|disgusting|stupid|useless)\b|\b(?:shut up| nobody likes you|everyone hates you)\b", re.I),
        2,
        "The text contains insulting or degrading language.",
    ),
    (
        "threatening language",
        re.compile(r"\b(?:i will|i'll|we will|we'll)\s+(?:hurt|harm|attack|find you|come after you)\b|\byou(?:'ll| will)\s+regret\s+this\b", re.I),
        4,
        "The text contains language that may be perceived as a threat.",
    ),
    (
        "coercion or intimidation",
        re.compile(r"\b(?:do this or else|if you don't.{0,40}(?:regret|pay|expose)|you have no choice|i'll make you)\b", re.I),
        3,
        "The text may use pressure or intimidation to influence someone's actions.",
    ),
    (
        "privacy or exposure pressure",
        re.compile(r"\b(?:leak|post|publish|share)\b.{0,50}\b(?:your photos|your messages|your address|your private information|your secrets)\b", re.I),
        3,
        "The text may threaten to expose private information.",
    ),
    (
        "repeated unwanted contact",
        re.compile(r"\b(?:stop contacting me|leave me alone|do not contact me|don't contact me)\b", re.I),
        1,
        "The message expresses a boundary against further contact. Context is needed to determine whether it is being respected.",
    ),
    (
        "identity-based abuse",
        re.compile(r"\b(?:because of your race|because of your religion|because you're disabled|slur|go back to where you came from)\b", re.I),
        3,
        "The text may contain identity-targeted abusive language.",
    ),
]


def analyze_interaction(content: str) -> AnalysisResponse:
    """Analyze text voluntarily submitted by a user for potential online abuse indicators."""
    text = (content or "").strip()
    if not text:
        return AnalysisResponse(
            module=ModuleName.CYBERSHIELD,
            status="COMPLETED",
            risk_level="REVIEW",
            indicators=["No message text was supplied."],
            explanation="There is not enough text to assess the interaction.",
            limitations=["No conversation history or sender identity was examined."],
            recommended_actions=["Provide the relevant message text without passwords, one-time codes, or private identifying information."],
        )

    indicators = []
    score = 0
    for label, pattern, weight, explanation in PATTERNS:
        if pattern.search(text):
            indicators.append(f"{label}: {explanation}")
            score += weight

    if len(text) > 5000:
        indicators.append("Only the submitted text is assessed; longer conversation context may be important.")

    if score >= 6:
        risk = "SUSPICIOUS"
    elif score >= 2:
        risk = "REVIEW"
    else:
        risk = "LOW_CONCERN"

    if not indicators:
        indicators.append("No configured harassment or intimidation indicators were detected. This does not prove the interaction is harmless.")

    actions = []
    if score >= 2:
        actions.extend([
            "Avoid escalating the exchange; consider pausing before replying.",
            "Save relevant messages and dates if you may need to report the interaction.",
            "Use the platform's block or report tools if the contact is unwanted or continues.",
        ])
    else:
        actions.append("Consider the surrounding conversation and tone before drawing conclusions.")

    actions.extend([
        "If there is an immediate safety concern, contact a trusted adult or appropriate local emergency support.",
        "Do not share passwords, one-time codes, home addresses, or other sensitive personal information.",
    ])

    return AnalysisResponse(
        module=ModuleName.CYBERSHIELD,
        status="COMPLETED",
        risk_level=risk,
        indicators=indicators,
        explanation=(
            "CyberShield reviewed only the text voluntarily submitted. It identifies wording patterns "
            "that may warrant attention; it cannot determine intent, verify events, or diagnose a relationship."
        ),
        limitations=[
            "This is a rule-based text review, not a determination that a person is abusive or dangerous.",
            "Meaning depends on context, tone, language, culture, and the wider conversation.",
            "No sender identity, account, device, location, or external service was accessed.",
        ],
        recommended_actions=list(dict.fromkeys(actions)),
    )
'@
Set-Content -Path (Join-Path $moduleDir "engine.py") -Value $engine -Encoding utf8
Set-Content -Path (Join-Path $moduleDir "__init__.py") -Value "" -Encoding utf8

$routes = @'
from fastapi import APIRouter

from backend.app.modules.scamshield.engine import analyze_message
from backend.app.modules.webshield.engine import analyze_url
from backend.app.modules.appshield.engine import analyze_app
from backend.app.modules.cybershield.engine import analyze_interaction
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

    if module == ModuleName.APPSHIELD:
        return analyze_app(request.content)

    if module == ModuleName.CYBERSHIELD:
        return analyze_interaction(request.content)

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
Set-Content -Path $routesPath -Value $routes -Encoding utf8

# Update older tests so IdentityShield remains the only unimplemented module.
$legacyTests = @(
    (Join-Path $testsDir "test_scamshield.py"),
    (Join-Path $testsDir "test_appshield.py")
)
foreach ($file in $legacyTests) {
    if (Test-Path $file) {
        $body = Get-Content $file -Raw
        $body = $body.Replace("/api/v1/cybershield/analyze", "/api/v1/identityshield/analyze")
        $body = $body.Replace('"/api/v1/cybershield/analyze"', '"/api/v1/identityshield/analyze"')
        $body = $body.Replace('"cybershield"', '"identityshield"')
        $body = $body.Replace("cybershield/analyze", "identityshield/analyze")
        Set-Content -Path $file -Value $body -Encoding utf8
    }
}

$tests = @'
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
'@
Set-Content -Path (Join-Path $testsDir "test_cybershield.py") -Value $tests -Encoding utf8

Write-Host ""
Write-Host "CyberShield engine and API route created." -ForegroundColor Green
Write-Host "Running complete test suite..." -ForegroundColor Cyan
python -m pytest -q
if ($LASTEXITCODE -ne 0) {
    throw "Tests failed. Send the complete pytest output before committing."
}
Write-Host ""
Write-Host "CyberShield setup and tests completed successfully." -ForegroundColor Green
Write-Host "Next: git add . ; git commit -m `"Implement CyberShield interaction analysis`""
