import type { ScanResult } from "./types";

// Used for the "See Example Report" CTA on the landing page
export const EXAMPLE_REPORT: ScanResult = {
  scan_id: "example-001",
  url: "https://profiles.example.invalid",
  status: "complete",
  scan_mode: "active",
  risk_score: 72,
  risk_level: "high",
  scan_duration_seconds: 8.42,
  js_bundles_scanned: 3,
  endpoints_discovered: 14,
  ai_enhanced: true,
  ai_enhanced_count: 2,
  total_critical: 1,
  total_high: 2,
  total_medium: 2,
  total_low: 1,
  findings: [
    {
      id: "exposed_openai_key",
      title: "Exposed OpenAI API Key in JS Bundle",
      verification: "observed",
      severity: "critical",
      category: "Secret Exposure",
      technical_detail:
        "Found pattern matching `sk-[A-Za-z0-9]{48}` inside /assets/index-a4f2.js at offset 14,221.\nVariable name: OPENAI_API_KEY",
      business_impact:
        "If active, a browser-visible credential could allow unauthorized use of paid services.",
      evidence: "const OPENAI_API_KEY = \"sk-proj-************************************\";",
      fix_available: true,
      ai_reasoning: "Move all third-party API calls server-side via an Edge Function and rotate the leaked key.",
      fix_code: "const key = process.env.OPENAI_API_KEY; // server only\nif (!key) throw new Error('Missing server configuration');",
      fix_steps: ["Revoke and replace any exposed credential.", "Use a server-only secret store and require authorization.", "Rebuild and confirm the credential is absent from browser assets."],
    },
    {
      id: "cors_wildcard",
      title: "Open CORS Policy (Access-Control-Allow-Origin: *)",
      verification: "observed",
      severity: "high",
      category: "CORS Misconfiguration",
      technical_detail: "Response header: Access-Control-Allow-Origin: *\nEndpoint: /api/users",
      business_impact:
        "Other origins can read eligible public responses. Check whether the returned content is intended to be public.",
      fix_available: true,
      fix_code:
        "// Restrict to known origins\nconst allowed = [\"https://yourapp.com\"];\nres.setHeader(\"Access-Control-Allow-Origin\", allowed.includes(origin) ? origin : \"\");",
    },
    {
      id: "missing_rls",
      title: "Anonymous reads observed on profiles",
      verification: "observed",
      severity: "high",
      category: "Database Security",
      technical_detail: "Probed table `profiles` via REST endpoint — returned rows without authentication.",
      business_impact:
        "Check which profile fields should be public. The observed rows alone do not establish whether RLS is disabled.",
      fix_available: true,
      fix_code:
        "alter table public.profiles enable row level security;\n\ncreate policy \"users read own profile\"\n  on public.profiles for select\n  using (auth.uid() = id);",
    },
    {
      id: "no_rate_limit",
      title: "No throttling observed in this sample",
      verification: "observed",
      severity: "medium",
      category: "Abuse Protection",
      technical_detail: "Sent 60 requests in 5s to /api/generate — all 200 OK with no 429 responses.",
      business_impact:
        "If requests incur charges, verify quotas and spending alerts. Higher limits may still apply.",
      fix_available: false,
    },
    {
      id: "missing_csp",
      title: "Missing Content-Security-Policy Header",
      verification: "observed",
      severity: "medium",
      category: "Security Headers",
      technical_detail: "No CSP header present on root document response.",
      business_impact:
        "Increases the blast radius of any XSS vulnerability — attackers can inject scripts that exfiltrate sessions.",
      fix_available: true,
      fix_code: "Content-Security-Policy: default-src 'self'; script-src 'self'",
    },
    {
      id: "stale_referrer_policy",
      title: "Weak Referrer-Policy",
      verification: "observed",
      severity: "low",
      category: "Security Headers",
      technical_detail: "Referrer-Policy: no-referrer-when-downgrade",
      business_impact:
        "Sensitive URL paths (with tokens or IDs) may leak to third-party sites in the Referer header.",
      fix_available: true,
      fix_code: "Referrer-Policy: strict-origin-when-cross-origin",
    },
  ],
};
