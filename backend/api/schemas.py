from pydantic import BaseModel, ConfigDict
from typing import Optional, List


class ScanRequest(BaseModel):
    url: str

    model_config = ConfigDict(json_schema_extra={
            "example": {
                "url": "https://myapp.vercel.app"
            }
        })


class FindingResponse(BaseModel):
    id: str
    title: str
    severity: str
    category: str
    technical_detail: str
    business_impact: str
    location: Optional[str] = None
    evidence: Optional[str] = None
    fix_available: bool = False
    fix_code: Optional[str] = None
    verification: str = "suspected"


class ScanResponse(BaseModel):
    scan_id: str
    url: str
    status: str
    risk_score: int
    risk_level: str
    findings: List[FindingResponse]
    total_critical: int
    total_high: int
    total_medium: int
    total_low: int
    scan_duration_seconds: float
    js_bundles_scanned: int
    endpoints_discovered: int
    supabase_detected: bool
    scan_mode: str = "passive"


class CodeScanRequest(BaseModel):
    ai_review: bool = False  # sends code excerpts to Groq
    rls_sql: Optional[str] = None
    firebase_rules: Optional[str] = None
    schema_sql: Optional[str] = None
    api_route_code: Optional[str] = None
    env_var_names: Optional[str] = None

    model_config = ConfigDict(json_schema_extra={
            "example": {
                "rls_sql": "CREATE POLICY test ON profiles USING(true);",
                "env_var_names": "NEXT_PUBLIC_OPENAI_KEY\nNEXT_PUBLIC_STRIPE_SECRET"
            }
        })
