from pydantic import BaseModel, HttpUrl
from typing import Optional, List
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ScanType(str, Enum):
    URL = "url"
    CODE = "code"
    SCHEMA = "schema"


class URLScanRequest(BaseModel):
    url: str
    scan_types: Optional[List[str]] = [
        "secrets",
        "headers",
        "endpoints",
        "ratelimit",
        "rls"
    ]


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    category: str
    technical_detail: str
    business_impact: str
    location: Optional[str] = None
    evidence: Optional[str] = None
    fix_available: bool = False
    fix_code: Optional[str] = None


class ScanResult(BaseModel):
    scan_id: str
    url: str
    status: str
    risk_score: int
    findings: List[Finding]
    total_critical: int
    total_high: int
    total_medium: int
    scan_duration_seconds: float
    js_bundles_scanned: int
    endpoints_discovered: int