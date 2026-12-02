from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from defense_guardian.guardian_engine import guardian


app = FastAPI(
    title="NetAegis Reflexive Defense API",
    version="1.0.0",
)


class GuardianEvent(BaseModel):
    event_type: str
    source_ip: str | None = None


@app.get("/")
def home() -> dict[str, str]:
    return {
        "project": "NetAegis",
        "module": "Reflexive Defense Protection",
        "status": "RUNNING",
    }


@app.get("/guardian/status")
def guardian_status() -> dict[str, Any]:
    return guardian.get_status()


@app.post("/guardian/event")
def record_guardian_event(event: GuardianEvent) -> dict[str, str]:
    try:
        guardian.record_event(event.event_type, event.source_ip)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    return {
        "status": "RECORDED",
        "guardian_mode": guardian.get_status()["mode"],
    }
