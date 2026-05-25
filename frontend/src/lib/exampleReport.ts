import type { ScanResult } from "./types";

// Used for the "See Example Report" CTA on the landing page
export const EXAMPLE_REPORT: ScanResult = {
  scan_id: "example-001",
  url: "https://demo-vibe-app.vercel.app",
  status: "complete",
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
      severity: "critical",
      category: "Secret Exposure",
      technical_detail:
        "Found pattern matching `sk-[A-Za-z0-9]{48}` inside /assets/index-a4f2.js at offset 14,221.\nVariable name: OPENAI_API_KEY",
      business_impact:
        "Anyone viewing your site source can copy this key and run unlimited requests on your account. A single attacker script could rack up thousands of dollars in OpenAI bills overnight.",
      evidence: "const OPENAI_API_KEY = \"sk-proj-************************************\";",
      fix_available: true,
      ai_reasoning: "Move all third-party API calls server-side via an Edge Function and rotate the leaked key.",
      fix_code:
        "// supabase/functions/ask-ai/index.ts\nimport \"https://deno.land/x/xhr@0.1.0/mod.ts\";\nimport { serve } from \"https://deno.land/std@0.190.0/http/server.ts\";\n\nserve(async (req) => {\n  const { prompt } = await req.json();\n  const r = await fetch(\"https://api.openai.com/v1/chat/completions\", {\n    method: \"POST\",\n    headers: {\n      \"Authorization\": `Bearer ${Deno.env.get(\"OPENAI_API_KEY\")}`,\n      \"Content-Type\": \"application/json\",\n    },\n    body: JSON.stringify({ model: \"gpt-4o-mini\", messages: [{ role: \"user\", content: prompt }] }),\n  });\n  return new Response(await r.text(), { headers: { \"Content-Type\": \"application/json\" } });\n});",
    },
    {
      id: "cors_wildcard",
      title: "Open CORS Policy (Access-Control-Allow-Origin: *)",
      severity: "high",
      category: "CORS Misconfiguration",
      technical_detail: "Response header: Access-Control-Allow-Origin: *\nEndpoint: /api/users",
      business_impact:
        "Any malicious website can read responses from your API on behalf of your logged-in users. This enables data theft from authenticated sessions.",
      fix_available: true,
      fix_code:
        "// Restrict to known origins\nconst allowed = [\"https://yourapp.com\"];\nres.setHeader(\"Access-Control-Allow-Origin\", allowed.includes(origin) ? origin : \"\");",
    },
    {
      id: "missing_rls",
      title: "Supabase Table Without RLS Enabled",
      severity: "high",
      category: "Database Security",
      technical_detail: "Probed table `profiles` via REST endpoint — returned rows without authentication.",
      business_impact:
        "Your entire users table is downloadable by anyone who knows the URL. Email addresses, names, and any sensitive fields are exposed.",
      fix_available: true,
      fix_code:
        "alter table public.profiles enable row level security;\n\ncreate policy \"users read own profile\"\n  on public.profiles for select\n  using (auth.uid() = id);",
    },
    {
      id: "no_rate_limit",
      title: "No Rate Limiting Detected",
      severity: "medium",
      category: "Abuse Protection",
      technical_detail: "Sent 60 requests in 5s to /api/generate — all 200 OK with no 429 responses.",
      business_impact:
        "A single abusive user can flood your AI endpoints and burn through your monthly budget in hours.",
      fix_available: false,
    },
    {
      id: "missing_csp",
      title: "Missing Content-Security-Policy Header",
      severity: "medium",
      category: "Security Headers",
      technical_detail: "No CSP header present on root document response.",
      business_impact:
        "Increases the blast radius of any XSS vulnerability — attackers can inject scripts that exfiltrate sessions.",
      fix_available: true,
      fix_code: "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'",
    },
    {
      id: "stale_referrer_policy",
      title: "Weak Referrer-Policy",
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
