export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type RiskLevel = "clean" | "low" | "medium" | "high" | "critical";
export type UserPlan = "free" | "pro" | "enterprise";
export type BillingCycle = "monthly" | "yearly" | "1week";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  technical_detail: string;
  business_impact: string;
  evidence?: string;
  fix_available: boolean;
  // How well the finding is backed by evidence; absent means "suspected"
  verification?: "proven" | "observed" | "suspected";
  fix_code?: string | null;
  fix_steps?: string[] | null;
  ai_reasoning?: string | null;
}

export interface ScanResult {
  scan_id: string;
  tree_sha?: string;
  url?: string;
  status: string;
  risk_score: number;
  risk_level: RiskLevel;
  findings: Finding[];
  total_critical: number;
  total_high: number;
  total_medium: number;
  total_low: number;
  scan_duration_seconds: number;
  js_bundles_scanned?: number;
  endpoints_discovered?: number;
  // URL scans: "active" only for a verified site
  scan_mode?: "passive" | "active";
  // Repository scans only
  files_scanned?: number;
  files_skipped?: number;
  truncated?: boolean;
  ci_configured?: boolean;
  deep_analysis?: "ok" | "failed" | "unavailable";
  ai_review?: AiReviewStatus | null;
  // Our own experimental model; null or absent when it did not apply
  code_model?: "ok" | "unavailable" | "nothing_to_review" | "failed" | null;
  dependency_check?: "ok" | "partial" | "failed" | "none";
  dependencies_checked?: number;
  dependencies_unchecked?: number;
  manifests_unreadable?: number;
  exploited_list_available?: boolean;
  ai_enhanced?: boolean;
  ai_enhanced_count?: number;
}

export interface SavedScan {
  id: string;
  scan_name: string | null;
  scan_result: ScanResult;
  created_at: string;
}

export interface CodeScanRequest {
  ai_review?: boolean;
  rls_sql?: string;
  firebase_rules?: string;
  schema_sql?: string;
  api_route_code?: string;
  env_var_names?: string;
}

export type AiReviewStatus =
  | "ok" | "nothing_to_review" | "unavailable" | "rate_limited" | "failed" | "sign_in_required";
