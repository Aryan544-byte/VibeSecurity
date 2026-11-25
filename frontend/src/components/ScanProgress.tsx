import { useMemo } from "react";
import {
  AIAgentActivity,
  AgentActivityItemData,
  ActivityType,
  ActivityStatus,
} from "@/components/ui/ai-agent-activity";

export interface ScanStep {
  label: string;
  status: "pending" | "running" | "done";
}

interface ScanProgressProps {
  steps: ScanStep[];
  percent: number;
  etaSeconds?: number;
}

const stepToActivityType: Record<string, ActivityType> = {
  "Connecting to target...": "api_request",
  "Downloading JS bundles...": "reading",
  "Scanning for exposed API keys...": "code_execution",
  "Auditing security headers...": "thinking",
  "Probing rate limits...": "tool_execution",
  "Running OWASP checks...": "thinking",
  "Running AI analysis...": "thinking",
  "Connecting to GitHub repository...": "api_request",
  "Fetching repository tree & file contents...": "reading",
  "Scanning code files against 30+ CWE rules...": "code_execution",
  "Checking package dependencies & CVEs...": "tool_execution",
  "Scanning for hardcoded secrets & tokens...": "code_execution",
  "Generating CI/CD GitHub Actions & GitLab workflow...": "thinking",
};

const stepDescriptions: Record<string, string> = {
  "Connecting to target...": "Validating TLS handshake and verifying origin endpoint availability",
  "Downloading JS bundles...": "Extracting client-side bundles, webpack chunks, and source maps",
  "Scanning for exposed API keys...": "Running regex AST heuristics against 60+ secret key providers (OpenAI, AWS, Supabase, Stripe)",
  "Auditing security headers...": "Verifying CSP, HSTS, X-Frame-Options, Permissions-Policy, and CORS",
  "Probing rate limits...": "Testing endpoint resilience against automated request bursts and DDoS thresholds",
  "Running OWASP checks...": "Synthesizing vulnerabilities, calculating CVSS impact, and generating security findings",
  "Running AI analysis...": "Synthesizing vulnerabilities, calculating CVSS impact, and generating code patches",
  "Connecting to GitHub repository...": "Connecting to GitHub API and validating repository permissions",
  "Fetching repository tree & file contents...": "Indexing source files across src/, api/, lib/, and workflow configs",
  "Scanning code files against 30+ CWE rules...": "Running AST heuristics for SSRF, SQLi, XSS, and command injection",
  "Checking package dependencies & CVEs...": "Cross-referencing package.json and requirements.txt against CVE databases",
  "Scanning for hardcoded secrets & tokens...": "Scanning entropy and patterns for leaked API keys, tokens, and credentials",
  "Generating CI/CD GitHub Actions & GitLab workflow...": "Synthesizing automated GitHub Actions / GitLab CI pipeline plugin",
};

const stepDetails: Record<string, { input: string | Record<string, string>; output: string | Record<string, string> }> = {
  "Connecting to target...": {
    input: { protocol: "HTTPS/2", cipher: "TLS_AES_256_GCM_SHA384" },
    output: { status: "200 OK", latency: "38ms" },
  },
  "Downloading JS bundles...": {
    input: "GET /assets/*.js",
    output: "Discovered client scripts & sourcemap bundles",
  },
  "Scanning for exposed API keys...": {
    input: "Scanning entropy & regex patterns for leaked secrets",
    output: "Pattern matching completed",
  },
  "Auditing security headers...": {
    input: "HEAD / HTTP/2",
    output: "Checked 12 baseline security headers",
  },
  "Probing rate limits...": {
    input: "Simulated rapid request burst (10 req/s)",
    output: "HTTP 429 backoff evaluated",
  },
  "Running OWASP checks...": {
    input: "OWASP Top 10 automated test heuristics",
    output: "Security assessment synthesized",
  },
  "Running AI analysis...": {
    input: "AI security model synthesizing findings and remediation diffs",
    output: "Security audit report ready",
  },
  "Connecting to GitHub repository...": {
    input: "GET /repos/{owner}/{repo}",
    output: "Repository validated (public access)",
  },
  "Fetching repository tree & file contents...": {
    input: "git ls-tree -r HEAD",
    output: "Discovered 42 source files",
  },
  "Scanning code files against 30+ CWE rules...": {
    input: "AST static analysis on JS, TS, Python",
    output: "30 CWE rules evaluated",
  },
  "Checking package dependencies & CVEs...": {
    input: "package.json / requirements.txt",
    output: "Checked against CVE advisory database",
  },
  "Scanning for hardcoded secrets & tokens...": {
    input: "Regex & Shannon entropy heuristic",
    output: "Secret scan completed",
  },
  "Generating CI/CD GitHub Actions & GitLab workflow...": {
    input: "Generate .github/workflows/vibeguard.yml",
    output: "CI/CD integration plugin ready",
  },
};

export function ScanProgress({ steps, percent, etaSeconds }: ScanProgressProps) {
  const size = 190;
  const stroke = 12;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const offset = c - (percent / 100) * c;

  const activities: AgentActivityItemData[] = useMemo(() => {
    return steps.map((s, idx) => {
      const type: ActivityType = stepToActivityType[s.label] || "tool_execution";
      const status: ActivityStatus =
        s.status === "done" ? "success" : s.status === "running" ? "running" : "pending";

      return {
        id: `step-${idx}`,
        type,
        title: s.label,
        status,
        description: stepDescriptions[s.label] || `Executing ${s.label.replace(/\.+$/, "")}...`,
        details: stepDetails[s.label],
      };
    });
  }, [steps]);

  return (
    <div className="flex w-full max-w-xl flex-col items-center gap-7 animate-fade-in">
      {/* Circular Progress Gauge */}
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <defs>
            <linearGradient id="scan-grad" x1="0" x2="1" y1="0" y2="1">
              <stop offset="0%" stopColor="#00D68F" />
              <stop offset="100%" stopColor="#05F5A4" />
            </linearGradient>
          </defs>
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            stroke="rgba(255,255,255,0.08)"
            strokeWidth={stroke}
            fill="none"
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            stroke="url(#scan-grad)"
            strokeWidth={stroke}
            fill="none"
            strokeLinecap="round"
            strokeDasharray={c}
            strokeDashoffset={offset}
            style={{ transition: "stroke-dashoffset 200ms ease" }}
          />
        </svg>

        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-4xl sm:text-5xl font-extrabold tabular-nums text-white tracking-tight">
            {Math.round(percent)}%
          </span>
          <span className="mt-1 text-[10px] font-bold uppercase tracking-widest text-[#00D68F] bg-[#00D68F]/10 px-2 py-0.5 rounded-full border border-[#00D68F]/20">
            Scanning
          </span>
        </div>

        <div className="pointer-events-none absolute inset-0 rounded-full bg-[#00D68F]/15 blur-2xl" />
      </div>

      {/* EasyUI AI Agent Activity Telemetry Card */}
      <div className="w-full">
        <AIAgentActivity
          activities={activities}
          isRunning={percent < 100}
          title="Security Audit Telemetry"
          agentName="VibeSecurity Agent"
          className="border border-white/10 bg-[#0B1015]/95 shadow-[0_20px_50px_rgba(0,0,0,0.8),0_0_20px_rgba(0,214,143,0.06)] backdrop-blur-xl rounded-2xl overflow-hidden"
        />
      </div>

      {etaSeconds !== undefined && (
        <p className="text-xs text-neutral-400 font-mono tracking-tight animate-pulse">
          ~{etaSeconds}s remaining
        </p>
      )}
    </div>
  );
}
