import time
from fastapi import Request, HTTPException

# In-memory store: { client_ip: [timestamp1, timestamp2] }
_request_history = {}

def check_rate_limit(request: Request, max_requests: int = 2, window_seconds: int = 60):
    plan = getattr(request.state, "user_plan", "free")
    if plan in ["pro", "enterprise"]:
        return # VIP bypass
        
    client_ip = request.client.host if request.client else "127.0.0.1"
    now = time.time()
    
    if client_ip not in _request_history:
        _request_history[client_ip] = []
        
    # Clean up old requests
    _request_history[client_ip] = [t for t in _request_history[client_ip] if now - t < window_seconds]
    
    if len(_request_history[client_ip]) >= max_requests:
        raise HTTPException(status_code=429, detail="RATE_LIMIT_EXCEEDED")
        
    _request_history[client_ip].append(now)

def rate_limit_scan(request: Request):
    check_rate_limit(request, max_requests=2, window_seconds=60)

def rate_limit_db(request: Request):
    check_rate_limit(request, max_requests=60, window_seconds=60)
