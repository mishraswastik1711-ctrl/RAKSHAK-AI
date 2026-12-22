from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.intelligence.engine import aggregate_analyses
from backend.app.schemas.common import (
    AggregatedAnalysisRequest,
    AnalysisResponse,
)

client = TestClient(app)


def sample(module, risk):
    return AnalysisResponse(
        module=module,
        status="COMPLETED",
        risk_level=risk,
        indicators=[f"{module} indicator"],
        explanation="Test analysis",
        limitations=["Rule-based analysis only."],
        recommended_actions=["Verify the source independently."],
    )


def test_aggregate_uses_highest_risk():
    request = AggregatedAnalysisRequest(
        analyses=[
            sample("scamshield", "LOW_CONCERN"),
            sample("webshield", "REVIEW"),
            sample("identityshield", "SUSPICIOUS"),
        ]
    )
    result = aggregate_analyses(request)
    assert result.overall_risk_level == "SUSPICIOUS"
    assert result.module_count == 3


def test_aggregate_combines_indicators_and_recommendations():
    request = AggregatedAnalysisRequest(
        analyses=[
            sample("scamshield", "REVIEW"),
            sample("cybershield", "REVIEW"),
        ]
    )
    result = aggregate_analyses(request)
    assert len(result.indicators) == 2
    assert len(result.recommended_actions) > 0
    assert result.risk_distribution["REVIEW"] == 2


def test_aggregate_api_endpoint():
    payload = {
        "analyses": [
            {
                "module": "scamshield",
                "status": "COMPLETED",
                "risk_level": "SUSPICIOUS",
                "indicators": ["Urgent payment request"],
                "explanation": "Suspicious request.",
                "limitations": ["Rule-based analysis."],
                "recommended_actions": ["Verify independently."],
            },
            {
                "module": "webshield",
                "status": "COMPLETED",
                "risk_level": "REVIEW",
                "indicators": ["Unusual URL structure"],
                "explanation": "Review URL.",
                "limitations": ["No live lookup."],
                "recommended_actions": ["Avoid unverified links."],
            },
        ]
    }

    response = client.post(
        "/api/v1/intelligence/aggregate",
        json=payload,
    )

    assert response.status_code == 200
    assert response.json()["overall_risk_level"] == "SUSPICIOUS"
    assert response.json()["module_count"] == 2
