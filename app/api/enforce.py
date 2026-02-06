from fastapi import APIRouter, Depends, Request, HTTPException, status
from app.core.security import SovereignAuth
from app.services.observability import ObservabilityService
import time
from typing import Dict, Any

router = APIRouter()

# Simple In-Memory Replay/Rate-Limit store for demo
# In production, this would use Redis/SQL
REPLAY_CACHE = {} 
RATE_LIMITS = {}

@router.post("/enforce")
async def enforce(request: Request, payload: Dict[str, Any] = Depends(SovereignAuth.verify_token)):
    start_time = time.time()
    client_ip = request.client.host
    resource = request.query_params.get("resource", "default")
    
    # Metadata for observability
    obs_metadata = {
        "start_time": start_time,
        "sub": payload.get("sub"),
        "resource": resource,
        "method": request.method,
        "path": request.url.path,
        "ip": client_ip
    }

    try:
        # 1. Replay Protection (Mock)
        jti = payload.get("jti")
        if jti:
            if jti in REPLAY_CACHE:
                reason = "Replay attack detected (duplicate JTI)"
                await ObservabilityService.emit_insightflow_event("DENY", reason, obs_metadata)
                await ObservabilityService.log_to_bucket("DENY", reason, obs_metadata, payload)
                raise HTTPException(status_code=403, detail=reason)
            REPLAY_CACHE[jti] = time.time()

        # 2. Rate Limiting (Mock)
        now = time.time()
        user_key = f"{payload.get('sub')}:{client_ip}"
        history = RATE_LIMITS.get(user_key, [])
        history = [t for t in history if now - t < 60] # 1 minute window
        
        if len(history) >= 5: # Small limit for demo visibility
            reason = "Rate limit breached (max 5 req/min)"
            await ObservabilityService.emit_insightflow_event("DENY", reason, obs_metadata)
            await ObservabilityService.log_to_bucket("DENY", reason, obs_metadata, payload)
            raise HTTPException(status_code=429, detail=reason)
        
        history.append(now)
        RATE_LIMITS[user_key] = history

        # 3. Final Decision
        decision = "ALLOW"
        reason = "Valid identity and policy compliance"
        
        # Telemetry & Audit
        await ObservabilityService.emit_insightflow_event(decision, reason, obs_metadata)
        await ObservabilityService.log_to_bucket(decision, reason, obs_metadata, payload)
        
        return {
            "status": decision,
            "decision_id": str(time.time()),
            "principal": payload.get("sub"),
            "resource": resource
        }

    except HTTPException:
        raise
    except Exception as e:
        # Fail-Closed logic for unexpected errors
        reason = f"Internal processing error: {str(e)}"
        await ObservabilityService.emit_insightflow_event("DENY", reason, obs_metadata)
        raise HTTPException(status_code=500, detail="Internal security error (Fail-Closed)")
