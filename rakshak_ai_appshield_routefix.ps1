$ErrorActionPreference = "Stop"

$root = Get-Location
$routesPath = Join-Path $root "backend\app\api\routes.py"

if (-not (Test-Path (Join-Path $root "backend\app\modules\appshield\engine.py"))) {
    throw "AppShield engine not found. Run this from the RAKSHAK-AI project root."
}
if (-not (Test-Path $routesPath)) {
    throw "API routes file not found."
}

$routes = @'
from fastapi import APIRouter

from backend.app.modules.scamshield.engine import analyze_message
from backend.app.modules.webshield.engine import analyze_url
from backend.app.modules.appshield.engine import analyze_app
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

Write-Host "AppShield API route integrated." -ForegroundColor Green
Write-Host "Running complete test suite..." -ForegroundColor Cyan
python -m pytest -q
if ($LASTEXITCODE -ne 0) {
    throw "Tests failed. Copy the complete output and send it for repair."
}

Write-Host ""
Write-Host "AppShield integration passed all tests." -ForegroundColor Green
Write-Host "Next: git add . ; git commit -m `"Implement AppShield permission and policy analysis`""
