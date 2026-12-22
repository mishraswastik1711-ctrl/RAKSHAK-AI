from fastapi import APIRouter, HTTPException, Request

from backend.app.modules.scamshield.engine import analyze_message
from backend.app.modules.webshield.engine import analyze_url
from backend.app.modules.appshield.engine import analyze_app
from backend.app.modules.cybershield.engine import analyze_interaction
from backend.app.modules.identityshield.engine import analyze_identity

from backend.app.schemas.common import (
    AnalysisRequest,
    AnalysisResponse,
    ModuleName,
    AggregatedAnalysisRequest,
    AggregatedAnalysisResponse,
)

from backend.app.intelligence.engine import aggregate_analyses
from backend.app.rate_limit import limiter

from backend.app.api.auth_routes import auth_router
from backend.app.api.history_routes import history_router


router = APIRouter(
    prefix="/api/v1",
    tags=["Analysis"],
)


@router.post(
    "/{module}/analyze",
    response_model=AnalysisResponse,
)
@limiter.limit("30/minute")
async def analyze_content(
    request: Request,
    module: ModuleName,
    analysis_request: AnalysisRequest,
):
    if module == ModuleName.SCAMSHIELD:
        return analyze_message(analysis_request.content)

    if module == ModuleName.WEBSHIELD:
        return analyze_url(analysis_request.content)

    if module == ModuleName.APPSHIELD:
        return analyze_app(analysis_request.content)

    if module == ModuleName.CYBERSHIELD:
        return analyze_interaction(analysis_request.content)

    if module == ModuleName.IDENTITYSHIELD:
        return analyze_identity(analysis_request.content)

    return AnalysisResponse(
        module=module,
        status="NOT_IMPLEMENTED",
        explanation=(
            f"{module.value} is connected to the API, but its analysis "
            "engine has not been implemented yet."
        ),
        limitations=[
            "No threat detection or security assessment has been performed."
        ],
        recommended_actions=[
            "Do not treat this response as a security assessment."
        ],
    )


@router.post(
    "/intelligence/aggregate",
    response_model=AggregatedAnalysisResponse,
)
@limiter.limit("30/minute")
async def aggregate_intelligence(
    request: Request,
    aggregate_request: AggregatedAnalysisRequest,
):
    try:
        return aggregate_analyses(aggregate_request)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc


router.include_router(auth_router)
router.include_router(history_router)