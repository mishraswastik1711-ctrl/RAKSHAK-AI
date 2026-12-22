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

class AggregatedAnalysisRequest(BaseModel):
    analyses: list[AnalysisResponse] = Field(
        min_length=1,
        max_length=5,
        description="Completed module analysis results to aggregate.",
    )


class AggregatedAnalysisResponse(BaseModel):
    overall_risk_level: Literal["LOW_CONCERN", "REVIEW", "SUSPICIOUS"]
    module_count: int
    risk_distribution: dict[str, int]
    analyses: list[AnalysisResponse]
    indicators: list[str] = Field(default_factory=list)
    explanation: str
    limitations: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)