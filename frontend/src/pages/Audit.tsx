import { useEffect, useMemo, useRef, useState, useCallback } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Shield,
  Sparkles,
  RefreshCw,
  ExternalLink,
  RotateCcw,
  KeyRound,
  Database,
  Globe,
  Lock,
  Bug,
  FileCode2,
  Github,
  GitBranch,
  ChevronRight,
} from "lucide-react";
import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";
import { RiskGauge } from "@/components/RiskGauge";
import { FindingCard } from "@/components/FindingCard";
import { ScanProgress, type ScanStep } from "@/components/ScanProgress";
import { SeverityBadge } from "@/components/SeverityBadge";
import { scanUrl, scanCode, scanRepo, API_BASE, downloadReport, describeDependencyCheck, describeAiReview } from "@/lib/api";
import { EXAMPLE_REPORT } from "@/lib/exampleReport";
import { CODE_SAMPLES } from "@/lib/codeSamples";
import type { Finding, ScanResult, Severity } from "@/lib/types";
import { cn } from "@/lib/utils";
import { OwnershipPanel } from "@/components/OwnershipPanel";
import { toast } from "sonner";
import { useAuth } from "@/context/AuthContext";
import { AdBanner } from "@/components/AdBanner";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";
import { Chat, type ChatMessageItem } from "@/components/ui/chat";
import { GlitchText } from "@/components/ui/glitch-text";

// ─── Scan Category Definitions ───────────────────────────────────────────────
interface ScanCategory {
  id: string;
  label: string;
  shortLabel: string;
  icon: React.ReactNode;
  color: string;
  glowColor: string;
  borderColor: string;
  welcome: string;
  placeholder: string;
  steps: ScanStep[];
  proOnly?: boolean;
}

const SCAN_CATEGORIES: ScanCategory[] = [
  {
    id: "url",
    label: "Full URL Security Scan",
    shortLabel: "URL Scan",
    icon: <Globe className="w-4 h-4" />,
    color: "text-emerald-400",
    glowColor: "rgba(0,214,143,0.25)",
    borderColor: "border-emerald-500/40",
    welcome:
      "👋 **Welcome to VibeSecurity!**\n\nProvide a live website or web app URL to run a full security audit — leaked API keys, OWASP Top 10, rate-limiting, CORS, security headers, and more.",
    placeholder: "Enter website URL (e.g. https://your-app.com)...",
    steps: [
      { label: "Connecting to target...", status: "pending" },
      { label: "Downloading JS bundles...", status: "pending" },
      { label: "Scanning for exposed API keys...", status: "pending" },
      { label: "Auditing security headers...", status: "pending" },
      { label: "Probing rate limits...", status: "pending" },
      { label: "Running OWASP checks...", status: "pending" },
    ],
  },
  {
    id: "code",
    label: "Code Security Scanner",
    shortLabel: "Code Paste",
    icon: <FileCode2 className="w-4 h-4" />,
    color: "text-teal-400",
    glowColor: "rgba(20,184,166,0.25)",
    borderColor: "border-teal-500/40",
    welcome:
      "📝 **Code Security Scanner (30+ CWE Rules)**\n\nPaste any snippet of your code (JavaScript, TypeScript, Python, Next.js, API routes) directly here. We'll run static AST heuristics to catch SQL injection, SSRF, Path Traversal, ReDoS, hardcoded secrets, and missing auth checks.",
    placeholder: "Paste code snippet to analyze (JS, TS, Python, Next.js, API routes)...",
    steps: [
      { label: "Parsing code structure...", status: "pending" },
      { label: "Scanning for hardcoded secrets...", status: "pending" },
      { label: "Checking insecure patterns...", status: "pending" },
      { label: "Running static analysis...", status: "pending" },
      { label: "Generating code report...", status: "pending" },
    ],
  },
  {
    id: "github",
    label: "GitHub CI/CD & Repo Scan",
    shortLabel: "GitHub CI/CD",
    icon: <Github className="w-4 h-4" />,
    color: "text-indigo-400",
    glowColor: "rgba(99,102,241,0.25)",
    borderColor: "border-indigo-500/40",
    welcome:
      "🚀 **GitHub Repository Security Scan**\n\nProvide any public GitHub repository link (e.g. `https://github.com/owner/repo` or `facebook/react`) to run the code and secret rules over its JavaScript, TypeScript and Python files (up to 60 files), look up its dependencies for known vulnerabilities and check whether it runs VibeSecurity in CI.",
    placeholder: "Enter public GitHub repo URL (e.g. https://github.com/owner/repo)...",
    steps: [
      { label: "Connecting to GitHub repository...", status: "pending" },
      { label: "Fetching repository tree & file contents...", status: "pending" },
      { label: "Scanning code files against 30+ CWE rules...", status: "pending" },
      { label: "Scanning for hardcoded secrets & tokens...", status: "pending" },
    ],
  },
  {
    id: "api",
    label: "API Config & Key Leaks",
    shortLabel: "API Keys",
    icon: <KeyRound className="w-4 h-4" />,
    color: "text-red-400",
    glowColor: "rgba(255,71,87,0.2)",
    borderColor: "border-red-500/40",
    welcome:
      "🔑 **API Key & Configuration Leak Scanner**\n\nProvide your website URL and we'll deep-scan all JavaScript bundles for accidentally exposed API keys — OpenAI, Stripe, AWS, Firebase, Google Maps, Twilio, and 50+ more services.\n\n_This tab runs the URL scan. These checks need a site you have verified as yours._",
    placeholder: "Enter your app URL to scan for API key leaks...",
    steps: [
      { label: "Fetching JS bundles...", status: "pending" },
      { label: "Extracting string patterns...", status: "pending" },
      { label: "Matching API key signatures...", status: "pending" },
      { label: "Validating key entropy...", status: "pending" },
      { label: "Generating leak report...", status: "pending" },
    ],
  },
  {
    id: "database",
    label: "Database Security",
    shortLabel: "Database",
    icon: <Database className="w-4 h-4" />,
    color: "text-amber-400",
    glowColor: "rgba(245,158,11,0.2)",
    borderColor: "border-amber-500/40",
    welcome:
      "🗄️ **Database Security Scanner**\n\nEnter your app URL to probe database-related vulnerabilities — misconfigured Supabase connections, exposed Firebase rules, SQL injection vectors, and unsecured MongoDB endpoints.\n\n_This tab runs the URL scan. These checks need a site you have verified as yours._",
    placeholder: "Enter app URL to scan database security...",
    steps: [
      { label: "Connecting to target...", status: "pending" },
      { label: "Detecting database backends...", status: "pending" },
      { label: "Testing Supabase/Firebase rules...", status: "pending" },
      { label: "Probing SQL injection vectors...", status: "pending" },
      { label: "Checking auth bypass patterns...", status: "pending" },
    ],
    proOnly: true,
  },
  {
    id: "rls",
    label: "RLS & Auth Policies",
    shortLabel: "RLS Policies",
    icon: <Lock className="w-4 h-4" />,
    color: "text-violet-400",
    glowColor: "rgba(139,92,246,0.2)",
    borderColor: "border-violet-500/40",
    welcome:
      "🔒 **Row Level Security Check**\n\nProvide the URL of your app. If its bundle contains a Supabase URL and anon key, we test which tables an anonymous visitor can read.\n\n_This tab runs the URL scan. These checks need a site you have verified as yours._",
    placeholder: "Enter your app URL to test its Supabase RLS...",
    steps: [
      { label: "Connecting to Supabase...", status: "pending" },
      { label: "Enumerating tables...", status: "pending" },
      { label: "Checking RLS enablement...", status: "pending" },
      { label: "Analyzing policy rules...", status: "pending" },
      { label: "Testing auth bypass patterns...", status: "pending" },
    ],
    proOnly: true,
  },
  {
    id: "deps",
    label: "Dependency Audit",
    shortLabel: "Deps / CVEs",
    icon: <Bug className="w-4 h-4" />,
    color: "text-rose-400",
    glowColor: "rgba(244,63,94,0.2)",
    borderColor: "border-rose-500/40",
    welcome:
      "📦 **Dependency & CVE Scanner**\n\nProvide your app URL and we'll detect outdated packages with known CVEs, vulnerable JS libraries loaded in the browser, and insecure third-party scripts from your bundle.\n\n_This tab runs the URL scan. These checks need a site you have verified as yours._",
    placeholder: "Enter your app URL to audit dependencies & CVEs...",
    steps: [
      { label: "Scanning JS bundles...", status: "pending" },
      { label: "Extracting library fingerprints...", status: "pending" },
      { label: "Querying CVE database...", status: "pending" },
      { label: "Checking deprecated packages...", status: "pending" },
      { label: "Generating vulnerability report...", status: "pending" },
    ],
    proOnly: true,
  },
];

// ─── Helpers ─────────────────────────────────────────────────────────────────
type FilterValue = "all" | Severity;

function isValidUrl(str: string): boolean {
  const trimmed = str.trim();
  try {
    const withProto =
      trimmed.startsWith("http://") || trimmed.startsWith("https://")
        ? trimmed
        : `https://${trimmed}`;
    const parsed = new URL(withProto);
    return (
      !!parsed.hostname &&
      parsed.hostname.includes(".") &&
      parsed.hostname.length > 3
    );
  } catch {
    return false;
  }
}

function normalizeUrl(str: string): string {
  const trimmed = str.trim();
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

function isGithubUrl(str: string): boolean {
  const trimmed = str.trim();
  const ghRegex = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)\/?$/i;
  const shortRegex = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/;
  return ghRegex.test(trimmed) || shortRegex.test(trimmed);
}

function parseGithubRepo(str: string): { owner: string; repo: string; fullUrl: string } | null {
  const trimmed = str.trim();
  const ghRegex = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)\/?$/i;
  const m = trimmed.match(ghRegex);
  if (m) {
    return { owner: m[1], repo: m[2].replace(/\.git$/, ""), fullUrl: `https://github.com/${m[1]}/${m[2].replace(/\.git$/, "")}` };
  }
  const parts = trimmed.split("/");
  if (parts.length === 2 && parts[0] && parts[1]) {
    return { owner: parts[0], repo: parts[1].replace(/\.git$/, ""), fullUrl: `https://github.com/${parts[0]}/${parts[1].replace(/\.git$/, "")}` };
  }
  return null;
}

// ─── Single Scan Panel ────────────────────────────────────────────────────────
interface ScanPanelProps {
  category: ScanCategory;
  isPro: boolean;
  addScan: (data: ScanResult, url?: string) => Promise<void>;
  scanHistory: Array<{ id: string; scan_result: ScanResult; created_at: string }>;
  initFromParams?: { result: ScanResult; url: string } | null;
}

function ScanPanel({ category, isPro, addScan, scanHistory, initFromParams }: ScanPanelProps) {
  const [scanState, setScanState] = useState<"idle" | "scanning" | "done" | "error">("idle");
  const [steps, setSteps] = useState<ScanStep[]>(category.steps);
  const [percent, setPercent] = useState(0);
  // Off by default: turning it on sends code excerpts to an outside service
  const [aiReview, setAiReview] = useState(false);
  const offersAiReview = category.id === "code" || category.id === "github";
  const intervalRef = useRef<number | null>(null);

  // The welcome buttons outlive a render, so they call the latest handler
  const sendRef = useRef<(content: string) => void>(() => {});

  const makeWelcomeMessages = useCallback((): ChatMessageItem[] => [
    {
      id: `msg-welcome-${category.id}`,
      role: "assistant",
      author: "VibeSecurity Bot",
      timestamp: "Just now",
      content: category.welcome,
      customComponent:
        category.id === "code" ? (
          <div className="mt-2 space-y-2">
            <p className="text-[11px] text-neutral-400 font-medium">Try a sample code snippet:</p>
            <div className="flex flex-wrap gap-2">
              {CODE_SAMPLES.map((sample) => (
                <button
                  key={sample.label}
                  type="button"
                  onClick={() => sendRef.current(sample.code)}
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full border border-white/10 bg-[#161F28] hover:border-teal-500/40 hover:bg-[#1E293B] text-[11px] font-mono text-neutral-300 hover:text-white transition-all cursor-pointer"
                >
                  <FileCode2 className="w-3 h-3 text-teal-400" />
                  <span>{sample.label}</span>
                </button>
              ))}
            </div>
          </div>
        ) : category.id === "github" ? (
          <div className="mt-2 space-y-2">
            <p className="text-[11px] text-neutral-400 font-medium">Try a public repository:</p>
            <div className="flex flex-wrap gap-2">
              {[
                "https://github.com/facebook/react",
                "https://github.com/expressjs/express",
                "https://github.com/Aryan544-byte/VibeSecurity",
              ].map((repo) => (
                <button
                  key={repo}
                  type="button"
                  onClick={() => sendRef.current(repo)}
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full border border-white/10 bg-[#161F28] hover:border-indigo-500/40 hover:bg-[#1E293B] text-[11px] font-mono text-neutral-300 hover:text-white transition-all cursor-pointer"
                >
                  <Github className="w-3 h-3 text-indigo-400" />
                  <span>{repo.replace("https://github.com/", "")}</span>
                </button>
              ))}
            </div>
          </div>
        ) : undefined,
    },
  ], [category]);

  const [messages, setMessages] = useState<ChatMessageItem[]>(makeWelcomeMessages);

  // Init from params (URL ?example=1 or ?scan_id=xxx) — only for url tab
  useEffect(() => {
    if (initFromParams && category.id === "url") {
      const { result, url } = initFromParams;
      setMessages([
        ...makeWelcomeMessages(),
        {
          id: "msg-init-user",
          role: "user",
          content: url,
          timestamp: "Just now",
        },
        {
          id: "msg-init-result",
          role: "assistant",
          author: "VibeSecurity Bot",
          timestamp: "Just now",
          content: `✅ Audit loaded for **${url}** (${result.findings.length} findings, Risk Score: ${result.risk_score}/100):`,
          customComponent: (
            <ResultsView
              result={result}
              isPro={isPro}
              onRestart={handleResetChat}
            />
          ),
        },
      ]);
      setScanState("done");
    }
    // Loads a saved or example report once, when the page parameters change
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initFromParams]);

  useEffect(() => () => { if (intervalRef.current) window.clearInterval(intervalRef.current); }, []);

  const startProgressSimulation = (stepsList: ScanStep[]) => {
    if (intervalRef.current) {
      window.clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
    const initialSteps = stepsList.map((s, i) =>
      i === 0 ? { ...s, status: "running" as const } : { ...s, status: "pending" as const }
    );
    setSteps(initialSteps);
    setPercent(2);
    let stepIdx = 0;
    let p = 2;
    intervalRef.current = window.setInterval(() => {
      p = Math.min(95, p + Math.random() * 4 + 1.5);
      setPercent(p);
      const targetStep = Math.min(stepsList.length - 1, Math.floor((p / 100) * stepsList.length));
      if (targetStep > stepIdx) {
        stepIdx = targetStep;
        setSteps((curr) =>
          curr.map((s, i) => {
            if (i < stepIdx) return { ...s, status: "done" };
            if (i === stepIdx) return { ...s, status: "running" };
            return s;
          })
        );
      }
    }, 200);
  };

  const stopProgressSimulation = (success: boolean) => {
    if (intervalRef.current) {
      window.clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
    if (success) {
      setSteps((curr) => curr.map((s) => ({ ...s, status: "done" })));
      setPercent(100);
    }
  };

  const handleSendMessage = async (content: string) => {
    if (!content.trim() || scanState === "scanning") return;
    const userText = content.trim();

    // Determine tab type
    const isCodeTab = category.id === "code";
    const isGithubTab = category.id === "github";

    if (isGithubTab) {
      if (!isGithubUrl(userText)) {
        setMessages((prev) => [
          ...prev,
          { id: `msg-user-${Date.now()}`, role: "user", content: userText, timestamp: "Just now" },
          {
            id: `msg-invalid-${Date.now()}`,
            role: "assistant",
            author: "VibeSecurity Bot",
            timestamp: "Just now",
            content:
              "⚠️ **Invalid GitHub URL!** Please provide a valid public GitHub repo URL like `https://github.com/owner/repo` or `owner/repo` (e.g. `facebook/react`).",
          },
        ]);
        return;
      }
    } else if (!isCodeTab && !isValidUrl(userText)) {
      setMessages((prev) => [
        ...prev,
        { id: `msg-user-${Date.now()}`, role: "user", content: userText, timestamp: "Just now" },
        {
          id: `msg-invalid-${Date.now()}`,
          role: "assistant",
          author: "VibeSecurity Bot",
          timestamp: "Just now",
          content:
            "⚠️ **Invalid URL!** Please enter a proper website URL like `https://your-app.com` or `https://my-saas.vercel.app` to begin the scan.",
        },
      ]);
      return;
    }

    // Pro gate
    if (category.proOnly && !isPro) {
      setMessages((prev) => [
        ...prev,
        { id: `msg-user-${Date.now()}`, role: "user", content: userText, timestamp: "Just now" },
        {
          id: `msg-pro-${Date.now()}`,
          role: "assistant",
          author: "VibeSecurity Bot",
          timestamp: "Just now",
          content:
            "🔒 **Pro Plan Required**\n\nThis scan type is available on Pro and Enterprise plans. Upgrade to unlock unlimited scans, AI-generated fix code, database security scanning, RLS auditing, and more.",
        },
      ]);
      return;
    }

    let cleanUrl = userText;
    if (isGithubTab) {
      const parsed = parseGithubRepo(userText);
      cleanUrl = parsed ? parsed.fullUrl : userText;
    } else if (!isCodeTab) {
      cleanUrl = normalizeUrl(userText);
    }
    const userMsg: ChatMessageItem = { id: `msg-user-${Date.now()}`, role: "user", content: userText, timestamp: "Just now" };

    setScanState("scanning");
    startProgressSimulation(category.steps);

    setMessages((prev) => [
      ...prev,
      userMsg,
      {
        id: "msg-active-scan",
        role: "assistant",
        author: "VibeSecurity Bot",
        timestamp: "Just now",
        content: isCodeTab
          ? `🔍 Analyzing your code snippet against 30+ CWE rules...`
          : isGithubTab
          ? `🔍 Connecting to GitHub repository **${cleanUrl}** — scanning files & generating CI/CD workflow...`
          : `🔍 Scanning **${cleanUrl}** — running ${category.label.toLowerCase()} checks...`,
      },
    ]);

    try {
      const data = isCodeTab
        ? await scanCode({ api_route_code: userText, ai_review: aiReview })
        : isGithubTab
          ? await scanRepo(cleanUrl, aiReview)
          : await scanUrl(cleanUrl);
      stopProgressSimulation(true);
      setScanState("done");

      if (!isCodeTab) saveRecentScan(data, cleanUrl, isGithubTab);
      if (isPro) {
        await addScan(data, isCodeTab ? "Code Snippet" : cleanUrl);
        toast.success("Scan saved to your dashboard");
      }

      const label = isCodeTab ? "your code snippet" : `**${cleanUrl}**`;
      let content = `✅ Audit complete for ${label}: **${data.findings.length} findings**, Risk Score **${data.risk_score}/100**.`;
      if (data.ai_review) content += `\n\n${describeAiReview(data.ai_review)}`;
      if (data.code_model === "ok") {
        content += "\n\n🧪 Hints marked [Experimental model] come from our own model. It is often wrong: treat them only as places to look. They do not change the score.";
      }
      if (isGithubTab) {
        content += `\n\nScanned ${data.files_scanned} files` +
          (data.files_skipped ? ` (${data.files_skipped} more were not scanned)` : "") +
          (data.truncated ? ". This report does not cover the whole repository." : ".") +
          `\n\n${describeDependencyCheck(data)}` +
          (data.deep_analysis && data.deep_analysis !== "ok" ? "\n\n⚠️ Deeper code analysis did not run." : "") +
          (data.ci_configured
            ? "\n\n🟢 A workflow in this repository references VibeSecurity."
            : "\n\n🔴 No VibeSecurity workflow found. Add one with `uses: Aryan544-byte/VibeSecurity@main`.");
      }

      setMessages((prev) => [
        ...prev.filter((m) => m.id !== "msg-active-scan"),
        {
          id: `msg-done-${Date.now()}`,
          role: "assistant",
          author: "VibeSecurity Bot",
          timestamp: "Just now",
          content,
          customComponent: <ResultsView result={data} isPro={isPro} onRestart={handleResetChat} />,
        },
      ]);
    } catch (e) {
      stopProgressSimulation(false);
      const msg = e instanceof Error ? e.message : "Scan failed";
      const displayError = msg === "RATE_LIMIT_EXCEEDED"
        ? "Too many people are scanning right now! Please wait for your free turn, or upgrade to Pro to skip the queue."
        : e instanceof TypeError
          ? `Could not reach the VibeSecurity API at ${API_BASE}.`
          : msg;
      if (msg === "RATE_LIMIT_EXCEEDED") toast.error("Free scan limit reached. Please wait or upgrade.", { duration: 5000 });
      setScanState("error");
      setMessages((prev) => [
        ...prev.filter((m) => m.id !== "msg-active-scan"),
        {
          id: `msg-error-${Date.now()}`,
          role: "assistant",
          author: "VibeSecurity Bot",
          timestamp: "Just now",
          content: isCodeTab ? "❌ Code scan failed" : `❌ Scan failed for **${cleanUrl}**`,
          customComponent: (
            <Alert tone="danger" className="p-4 border-red-500/30 bg-red-500/10 shadow-lg" action={<NeonEdgeButton neonColor="emerald" size="sm" onClick={() => handleSendMessage(userText)}>Try again</NeonEdgeButton>}>
              <AlertTitle className="font-bold text-white">Scan Failed</AlertTitle>
              <AlertDescription className="text-xs text-red-200/90 mt-1">{displayError}</AlertDescription>
            </Alert>
          ),
        },
      ]);
    }
  };

  sendRef.current = handleSendMessage;

  const handleResetChat = () => {
    if (intervalRef.current) {
      window.clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
    setScanState("idle");
    setPercent(0);
    setSteps(category.steps);
    setMessages(makeWelcomeMessages());
  };

  const renderedMessages = useMemo(() => {
    return messages.map((m) => {
      if (m.id === "msg-active-scan") {
        return {
          ...m,
          customComponent: (
            <div className="mt-4 p-4 rounded-[18px] border border-white/10 bg-[#060A0E] shadow-inner">
              <ScanProgress steps={steps} percent={percent} />
            </div>
          ),
        };
      }
      return m;
    });
  }, [messages, steps, percent]);

  return (
    <div className="flex h-full flex-1 flex-col">
      {offersAiReview && (
        <label className="flex items-start gap-2 px-5 py-2 text-[11px] text-neutral-400 cursor-pointer">
          <input type="checkbox" checked={aiReview} onChange={(e) => setAiReview(e.target.checked)} />
          <span>
            Also ask an AI to look for flaws. Excerpts of this code, with detected secrets removed, are sent to
            Groq. Requires sign-in.
          </span>
        </label>
      )}
    <Chat
      messages={renderedMessages}
      onSendMessage={handleSendMessage}
      isGenerating={scanState === "scanning"}
      headerTitle={category.label}
      headerSubtitle={category.proOnly && !isPro ? "Pro Plan Required" : "Active — Ready to scan"}
      headerModelBadge={category.proOnly ? (isPro ? "Pro" : "🔒 Pro") : "Free"}
      composerPlaceholder={category.placeholder}
      accentColor={getAccentHex(category.id)}
      onClearChat={handleResetChat}
      className="h-full flex-1 border-none bg-transparent rounded-none"
    />
    </div>
  );
}

// Recent scans kept in this browser for the dashboard table
function saveRecentScan(data: ScanResult, target: string, isGithub: boolean) {
  const row = {
    id: data.scan_id,
    scanId: data.scan_id,
    displayId: `${isGithub ? "GH" : "SCAN"}-${data.scan_id.slice(0, 6).toUpperCase()}`,
    target,
    date: new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }),
    score: data.risk_score,
    findings: { c: data.total_critical, h: data.total_high, m: data.total_medium, l: data.total_low },
    status: "Complete",
    duration: `${data.scan_duration_seconds.toFixed(0)}s`,
    isGithub,
  };
  try {
    const previous = JSON.parse(localStorage.getItem("vibesecurity_scans_history") || "[]");
    localStorage.setItem(
      "vibesecurity_scans_history",
      JSON.stringify([row, ...previous.filter((s: { target: string }) => s.target !== target)]),
    );
  } catch {}
}

function getAccentHex(id: string): string {
  const map: Record<string, string> = {
    url: "#00D68F",
    code: "#14B8A6",
    github: "#6366F1",
    api: "#FF4757",
    database: "#F59E0B",
    rls: "#8B5CF6",
    deps: "#F43F5E",
  };
  return map[id] ?? "#00D68F";
}

// ─── Main Audit Page ──────────────────────────────────────────────────────────
const Audit = () => {
  const [params] = useSearchParams();
  const { isPro, addScan, scanHistory } = useAuth();
  const [activeTab, setActiveTab] = useState("url");

  // Scroll to top on mount
  useEffect(() => {
    window.scrollTo({ top: 0, left: 0, behavior: "instant" });
  }, []);

  // Init params (example or scan_id)
  const initFromParams = useMemo(() => {
    if (params.get("example") === "1") {
      return { result: EXAMPLE_REPORT, url: EXAMPLE_REPORT.url ?? "https://example-app.vercel.app" };
    }
    if (params.get("scan_id")) {
      const sid = params.get("scan_id");
      const found = scanHistory.find((s) => s.id === sid);
      if (found) return { result: found.scan_result, url: found.scan_result.url ?? "Saved Scan" };
    }
    return null;
  }, [params, scanHistory]);

  const activeCategory = SCAN_CATEGORIES.find((c) => c.id === activeTab)!;

  return (
    <div className="min-h-screen bg-[#060A0E]/95 text-foreground font-sans flex flex-col relative z-10">
      <NavBar />

      <main className="flex-1 container mx-auto max-w-[1400px] px-4 py-6 flex flex-col gap-4">
        {/* Top Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-primary/30 bg-primary/10 text-primary text-xs font-semibold mb-2">
              <Shield className="w-3.5 h-3.5" />
              <span>Multi-Category Security Scanner</span>
            </div>
            <GlitchText
              text="VibeSecurity Audit Lab"
              variant="rgb-split"
              color1="#00D68F"
              color2="#38BDF8"
              intensity="low"
              repeatDelay={5}
              as="h1"
              className="text-2xl sm:text-3xl font-extrabold tracking-tight text-white"
            />
            <p className="text-sm text-neutral-400 mt-1">
              Select a scan category below, then provide your URL or code to start.
            </p>
          </div>
        </div>

        {/* Main Two-Column Layout */}
        <div className="flex flex-col xl:flex-row gap-4 flex-1 min-h-[800px]">

          {/* ── LEFT SIDEBAR: Category Tabs ── */}
          <div className="xl:w-64 flex xl:flex-col gap-2 overflow-x-auto xl:overflow-visible pb-1 xl:pb-0 shrink-0">
            <div className="hidden xl:block text-[10px] font-bold uppercase tracking-widest text-neutral-500 px-1 mb-1">
              Scan Categories
            </div>
            {SCAN_CATEGORIES.map((cat) => {
              const isActive = activeTab === cat.id;
              const locked = cat.proOnly && !isPro;
              return (
                <button
                  key={cat.id}
                  onClick={() => setActiveTab(cat.id)}
                  className={cn(
                    "group relative flex items-center gap-3 px-4 py-3 rounded-[18px] border text-left transition-all duration-300 cursor-pointer shrink-0 xl:w-full",
                    isActive
                      ? "border-current bg-[#111118] shadow-lg"
                      : "border-white/8 bg-[#0B0F14]/80 hover:bg-[#111118]/80 hover:border-white/15",
                    isActive ? cat.color : "text-neutral-400 hover:text-neutral-200",
                  )}
                  style={
                    isActive
                      ? { boxShadow: `0 0 20px -6px ${cat.glowColor}, inset 0 1px 0 rgba(255,255,255,0.05)` }
                      : {}
                  }
                >
                  <span className={cn("transition-colors", isActive ? cat.color : "text-neutral-500 group-hover:text-neutral-300")}>
                    {cat.icon}
                  </span>
                  <div className="min-w-0">
                    <div className={cn("text-xs font-bold truncate xl:text-sm", isActive ? cat.color : "text-neutral-300")}>
                      <span className="xl:hidden">{cat.shortLabel}</span>
                      <span className="hidden xl:block">{cat.shortLabel}</span>
                    </div>
                    {locked && (
                      <div className="text-[9px] text-neutral-500 font-semibold uppercase tracking-wider">Pro only</div>
                    )}
                  </div>
                  {isActive && (
                    <ChevronRight className={cn("hidden xl:block w-3.5 h-3.5 ml-auto shrink-0", cat.color)} />
                  )}
                  {locked && (
                    <Lock className="w-3 h-3 ml-auto text-neutral-600 shrink-0" />
                  )}
                </button>
              );
            })}

            {/* Pro CTA */}
            {!isPro && (
              <div className="hidden xl:block mt-4 p-4 rounded-[18px] border border-emerald-500/20 bg-emerald-500/5 backdrop-blur-sm">
                <p className="text-[11px] font-bold text-emerald-400 mb-1">🔒 Unlock Pro</p>
                <p className="text-[10px] text-neutral-400 leading-relaxed mb-3">
                  Database, RLS, Dependency, and Code scanning require a Pro plan.
                </p>
                <NeonEdgeButton neonColor="emerald" size="sm" as="a" href="/pricing" className="w-full justify-center text-[11px]">
                  Upgrade →
                </NeonEdgeButton>
              </div>
            )}
          </div>

          {/* ── RIGHT PANEL: Active Chat ── */}
          <div className="flex-1 flex flex-col min-w-0">
            {/* Category header strip */}
            <div
              className={cn(
                "flex items-center gap-3 px-5 py-3 rounded-t-[24px] border-t border-l border-r",
                activeCategory.borderColor,
                "bg-[#0B0F14]/90 backdrop-blur-sm"
              )}
              style={{ borderBottomColor: "transparent" }}
            >
              <span className={activeCategory.color}>{activeCategory.icon}</span>
              <div className="flex-1 min-w-0">
                <div className={cn("text-sm font-bold", activeCategory.color)}>{activeCategory.label}</div>
                <div className="text-[10px] text-neutral-500">
                  {activeCategory.proOnly
                    ? isPro
                      ? "Pro — Full access"
                      : "Requires Pro plan — upgrade to unlock"
                    : "Free — Available to all users"}
                </div>
              </div>
              {activeCategory.proOnly && !isPro && (
                <NeonEdgeButton neonColor="emerald" size="sm" as="a" href="/pricing">
                  Upgrade to Pro
                </NeonEdgeButton>
              )}
            </div>

            {/* Chat container */}
            <div
              className={cn(
                "flex-1 flex flex-col rounded-b-[24px] border border-t-0",
                activeCategory.borderColor,
                "bg-[#0B1015]/95 shadow-2xl backdrop-blur-xl overflow-hidden"
              )}
              style={{ minHeight: "720px" }}
            >
              {SCAN_CATEGORIES.map((cat) => (
                <div
                  key={cat.id}
                  className={cn(
                    "flex-1 flex flex-col h-full transition-all duration-300",
                    activeTab === cat.id ? "flex" : "hidden"
                  )}
                  style={{ height: "100%" }}
                >
                  <ScanPanel
                    category={cat}
                    isPro={isPro}
                    addScan={addScan}
                    scanHistory={scanHistory}
                    initFromParams={cat.id === "url" ? initFromParams : null}
                  />
                </div>
              ))}
            </div>
          </div>
        </div>
      </main>

      <Footer />
    </div>
  );
};

// ─── Results View ─────────────────────────────────────────────────────────────
interface ResultsViewProps {
  result: ScanResult;
  isPro: boolean;
  onRestart?: () => void;
}

function ResultsView({ result, isPro, onRestart }: ResultsViewProps) {
  const [activeFilter, setActiveFilter] = useState<FilterValue>("all");

  const stats: { label: string; key: Severity; value: number; color: string }[] = [
    { label: "Critical", key: "critical", value: result.total_critical, color: "text-severity-critical" },
    { label: "High", key: "high", value: result.total_high, color: "text-severity-high" },
    { label: "Medium", key: "medium", value: result.total_medium, color: "text-severity-medium" },
    { label: "Low", key: "low", value: result.total_low, color: "text-severity-low" },
  ];

  const filters: { id: FilterValue; label: string }[] = [
    { id: "all", label: "All" },
    { id: "critical", label: "Critical" },
    { id: "high", label: "High" },
    { id: "medium", label: "Medium" },
    { id: "low", label: "Low" },
  ];

  const passiveSite = result.scan_mode === "passive" ? result.url : undefined;

  const currentFiltered = useMemo(() => {
    if (activeFilter === "all") return result.findings;
    return result.findings.filter((f) => f.severity === activeFilter);
  }, [result, activeFilter]);

  return (
    <div className="space-y-6 mt-3 animate-fade-in w-full text-foreground">
      <AdBanner />

      {/* Risk score header */}
      <div className="grid gap-6 rounded-[20px] border border-white/10 bg-[#060A0E]/90 p-5 backdrop-blur-md md:grid-cols-[auto_1fr] shadow-lg">
        <RiskGauge score={result.risk_score} level={result.risk_level} />
        <div className="flex flex-col justify-center gap-3">
          <div className="flex flex-wrap items-center gap-2 text-xs text-neutral-400">
            <span className="rounded-full border border-white/10 bg-[#141B22] px-3 py-0.5">
              Scan {result.scan_id.slice(0, 8)}
            </span>
            {result.url && (
              <span className="truncate max-w-[200px] sm:max-w-md rounded-full border border-white/10 bg-[#141B22] px-3 py-0.5 font-mono text-emerald-400">
                {result.url}
              </span>
            )}
            <span className="rounded-full border border-white/10 bg-[#141B22] px-3 py-0.5">
              {result.scan_duration_seconds.toFixed(2)}s
            </span>
            {result.js_bundles_scanned !== undefined && (
              <span className="rounded-full border border-white/10 bg-[#141B22] px-3 py-0.5">
                {result.js_bundles_scanned} bundles
              </span>
            )}
            {result.ai_enhanced && (
              <span className="inline-flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-3 py-0.5 text-primary text-[11px]">
                <Sparkles className="h-3 w-3" /> AI enhanced × {result.ai_enhanced_count ?? 0}
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {stats.map((s) => (
              <div key={s.key} className="rounded-[12px] border border-white/10 bg-[#141B22] p-2.5 text-center transition-all duration-300 hover:border-primary/30">
                <div className={cn("font-mono text-xl font-bold tabular-nums", s.color)}>{s.value}</div>
                <div className="mt-0.5 text-[10px] font-semibold uppercase tracking-wider text-neutral-400">{s.label}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Filters & Actions */}
      {passiveSite && <OwnershipPanel url={passiveSite} />}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {filters.map((f) => (
            <button
              key={f.id}
              onClick={() => setActiveFilter(f.id)}
              className={cn(
                "rounded-full border px-3 py-1 text-xs font-semibold transition-all cursor-pointer",
                activeFilter === f.id
                  ? "border-[#00D68F] bg-[#00D68F]/15 text-[#00D68F] shadow-sm shadow-[#00D68F]/20"
                  : "border-white/10 bg-[#141B22] text-neutral-400 hover:text-white"
              )}
            >
              {f.label}
              {f.id !== "all" && (
                <span className="ml-1 text-neutral-400">
                  {result.findings.filter((x) => x.severity === f.id).length}
                </span>
              )}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2">
          {isPro && (
            <button
              onClick={() => downloadReport(result).catch(() => toast.error("Could not create the PDF report"))}
              className="flex items-center gap-1.5 rounded-full border border-primary/40 bg-primary/10 px-4 py-1.5 text-xs font-semibold text-primary transition-all hover:bg-primary/20 cursor-pointer"
            >
              Download PDF Report
            </button>
          )}
          {onRestart && (
            <button
              onClick={onRestart}
              className="flex items-center gap-1.5 rounded-full border border-white/10 bg-[#141B22] px-4 py-1.5 text-xs font-semibold text-neutral-300 hover:text-white transition-all cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Scan Another</span>
            </button>
          )}
        </div>
      </div>

      {/* Findings Cards */}
      {currentFiltered.length === 0 ? (
        <div className="rounded-[20px] border border-white/10 bg-[#111118]/80 p-8 text-center">
          <SeverityBadge severity="info" className="mx-auto" />
          <p className="mt-3 text-sm text-neutral-400">No findings in this category. Clean posture!</p>
        </div>
      ) : (
        <div className="space-y-3">
          {currentFiltered.map((f, i) => (
            <FindingCard key={f.id + i} finding={f} index={i} isPro={isPro} />
          ))}
        </div>
      )}
    </div>
  );
}

export default Audit;
