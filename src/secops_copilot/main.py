from secops_copilot import __version__
from secops_copilot.audit import append_audit, new_audit_id, utc_now_iso
from secops_copilot.config import settings
from secops_copilot.llm import run_triage
from secops_copilot.schemas import HealthResponse, TriageRequest, TriageResponse

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware


app = FastAPI(
    title="QuantamWard SecOps Copilot",
    description="Defensive SOC alert triage API (mock, Ollama, or OpenAI).",
    version=__version__,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/healthz", response_model=HealthResponse)
async def healthz():
    return HealthResponse(
        status="ok",
        version=__version__,
        llm_mode=settings.llm_mode,
    )


@app.post("/api/v1/triage", response_model=TriageResponse)
async def triage(req: TriageRequest):
    audit_id = new_audit_id()
    try:
        llm_mode, payload = await run_triage(req.alert_title, req.alert_body)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e

    record = {
        "audit_id": audit_id,
        "ts": utc_now_iso(),
        "source_system": req.source_system,
        "case_id": req.case_id,
        "alert_title": req.alert_title,
        "llm_mode_used": llm_mode,
    }
    append_audit(settings.audit_log_path, record)

    try:
        return TriageResponse(
            audit_id=audit_id,
            suggested_severity=str(payload.get("suggested_severity", "medium")),
            summary=str(payload.get("summary", "")),
            mitre_guesses=list(payload.get("mitre_guesses") or []),
            recommended_next_steps=list(payload.get("recommended_next_steps") or []),
            analyst_questions=list(payload.get("analyst_questions") or []),
            llm_mode=llm_mode,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e
