from fastapi import APIRouter

from backend.app.modules.scamshield.engine import analyze_message
from backend.app.modules.webshield.engine import analyze_url
from backend.app.modules.appshield.engine import analyze_app
from backend.app.modules.cybershield.engine import analyze_interaction
from backend.app.modules.identityshield.engine import analyze_identity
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

    if module == ModuleName.IDENTITYSHIELD:
        return analyze_identity(request.content)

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
