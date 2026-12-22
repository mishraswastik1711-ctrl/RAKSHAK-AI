from backend.app.schemas.common import (
    AggregatedAnalysisRequest,
    AggregatedAnalysisResponse,
)

RISK_ORDER = {
    "LOW_CONCERN": 0,
    "REVIEW": 1,
    "SUSPICIOUS": 2,
}


def aggregate_analyses(
    request: AggregatedAnalysisRequest,
) -> AggregatedAnalysisResponse:
    completed = [
        item for item in request.analyses
        if item.status == "COMPLETED" and item.risk_level is not None
    ]

    if not completed:
        raise ValueError("At least one completed analysis with a risk level is required.")

    distribution = {
        "LOW_CONCERN": 0,
        "REVIEW": 0,
        "SUSPICIOUS": 0,
    }

    for item in completed:
        distribution[item.risk_level] += 1

    overall = max(
        (item.risk_level for item in completed),
        key=lambda risk: RISK_ORDER[risk],
    )

    indicators = list(dict.fromkeys(
        indicator
        for item in completed
        for indicator in item.indicators
    ))

    limitations = list(dict.fromkeys(
        limitation
        for item in completed
        for limitation in item.limitations
    ))

    recommendations = list(dict.fromkeys(
        action
        for item in completed
        for action in item.recommended_actions
    ))

    limitations.append(
        "This aggregate is a rule-based summary of supplied module results, "
        "not an independently validated AI verdict."
    )

    explanations = {
        "LOW_CONCERN": "No elevated risk level was reported by the completed modules.",
        "REVIEW": "At least one completed module reported indicators requiring review.",
        "SUSPICIOUS": "At least one completed module reported suspicious indicators.",
    }

    return AggregatedAnalysisResponse(
        overall_risk_level=overall,
        module_count=len(completed),
        risk_distribution=distribution,
        analyses=completed,
        indicators=indicators,
        explanation=explanations[overall],
        limitations=limitations,
        recommended_actions=recommendations,
    )