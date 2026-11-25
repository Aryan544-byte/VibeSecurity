"""
Live dashboard alerts.

CI posts an incident here with a shared token. The backend forwards it to one
user's private Realtime channel using the service role key. Browsers can only
receive (see frontend/supabase_migrations), so alerts cannot be faked from them.
"""
import hmac
import os
from typing import Literal, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from api.limiter import rate_limit_incident
from utils.logger import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/alerts", tags=["alerts"])


class Incident(BaseModel):
    id: str = Field(..., max_length=64)
    type: Literal["safe", "malicious"]
    threat: str = Field(..., max_length=500)
    repo: str = Field(..., max_length=200)
    branch: str = Field("main", max_length=200)
    committer: str = Field("unknown", max_length=100)
    cwe: Optional[str] = Field(None, max_length=40)
    time: str = Field("Just now", max_length=40)


@router.post("/incident", dependencies=[Depends(rate_limit_incident)])
async def publish_incident(request: Request, incident: Incident):
    expected = os.getenv("ALERT_INGEST_TOKEN", "")
    given = request.headers.get("X-Alert-Token", "")
    if not expected or not hmac.compare_digest(given.encode(), expected.encode()):
        raise HTTPException(status_code=403, detail="Invalid alert token")

    url = os.getenv("SUPABASE_URL")
    key = os.getenv("SUPABASE_SERVICE_ROLE_KEY")
    user_id = os.getenv("ALERT_USER_ID")
    if not url or not key or not user_id:
        raise HTTPException(status_code=503, detail="Live alerts are not configured")

    headers = {"apikey": key}
    if key.startswith("eyJ"):  # legacy JWT keys are also sent as a bearer token
        headers["Authorization"] = f"Bearer {key}"
    message = {
        "topic": f"incidents:{user_id}",
        "event": "live_incident",
        "payload": incident.model_dump(),
        "private": True,
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            res = await client.post(f"{url}/realtime/v1/api/broadcast", headers=headers,
                                    json={"messages": [message]})
    except httpx.HTTPError as e:
        logger.error(f"Broadcast failed: {e}")
        raise HTTPException(status_code=502, detail="Broadcast failed")
    if res.status_code >= 300:
        logger.error(f"Broadcast rejected: {res.status_code}")
        raise HTTPException(status_code=502, detail="Broadcast failed")
    return {"status": "sent"}
