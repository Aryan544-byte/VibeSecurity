import time
from fastapi import Request, HTTPException

# In-memory store: { (bucket, client_ip): [timestamp1, timestamp2] }
# Each bucket counts separately, so dashboard queries do not use up scan quota.
_request_history = {}

def check_rate_limit(request: Request, bucket: str, max_requests: int = 2, window_seconds: int = 60):
    plan = getattr(request.state, "user_plan", "free")
    if plan in ["pro", "enterprise"]:
        return # VIP bypass

    client_ip = request.client.host if request.client else "127.0.0.1"
    key = (bucket, client_ip)
    now = time.time()

    # Clean up old requests
    recent = [t for t in _request_history.get(key, []) if now - t < window_seconds]
    _request_history[key] = recent

    if len(recent) >= max_requests:
        raise HTTPException(status_code=429, detail="RATE_LIMIT_EXCEEDED")

    recent.append(now)

def rate_limit_scan(request: Request):
    check_rate_limit(request, "scan", max_requests=2, window_seconds=60)

def rate_limit_db(request: Request):
    check_rate_limit(request, "db", max_requests=60, window_seconds=60)

def rate_limit_ai(request: Request):
    check_rate_limit(request, "ai", max_requests=10, window_seconds=60)

def rate_limit_email(request: Request):
    check_rate_limit(request, "email", max_requests=5, window_seconds=60)

def rate_limit_incident(request: Request):
    check_rate_limit(request, "incident", max_requests=30, window_seconds=60)

def rate_limit_ownership(request: Request):
    check_rate_limit(request, "ownership", max_requests=20, window_seconds=60)
