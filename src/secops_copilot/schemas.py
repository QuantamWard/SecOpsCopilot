from pydantic import BaseModel, Field

from typing import List, Optional


class TriageRequest(BaseModel):
    alert_title: str = Field(..., min_length=1, max_length=500)
    alert_body: str = Field(..., min_length=1, max_length=50000)
    source_system: Optional[str] = None
    case_id: Optional[str] = None


class TriageResponse(BaseModel):
    audit_id: str
    suggested_severity: str
    summary: str
    mitre_guesses: List[str]
    recommended_next_steps: List[str]
    analyst_questions: List[str]
    llm_mode: str
    disclaimer: str = "Advisory output only. Human validation required."


class HealthResponse(BaseModel):
    status: str
    version: str
    llm_mode: str
