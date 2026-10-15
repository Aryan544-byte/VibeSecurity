import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Shield,
  Sparkles,
  RefreshCw,
  ExternalLink,
  RotateCcw,
} from "lucide-react";
import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";
import { RiskGauge } from "@/components/RiskGauge";
import { FindingCard } from "@/components/FindingCard";
import { ScanProgress, type ScanStep } from "@/components/ScanProgress";
import { SeverityBadge } from "@/components/SeverityBadge";
import { scanUrl, API_BASE } from "@/lib/api";
import { EXAMPLE_REPORT } from "@/lib/exampleReport";
import type { Finding, ScanResult, Severity } from "@/lib/types";
import { cn } from "@/lib/utils";
import { toast } from "sonner";
import { useAuth } from "@/context/AuthContext";
import { AdBanner } from "@/components/AdBanner";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";
import { Chat, type ChatMessageItem } from "@/components/ui/chat";
import { GlitchText } from "@/components/ui/glitch-text";

const baseSteps: ScanStep[] = [
  { label: "Connecting to target...", status: "pending" },
  { label: "Downloading JS bundles...", status: "pending" },
  { label: "Scanning for exposed API keys...", status: "pending" },
  { label: "Auditing security headers...", status: "pending" },
  { label: "Probing rate limits...", status: "pending" },
  { label: "Running security checks...", status: "pending" },
];

type FilterValue = "all" | Severity;

function isValidUrl(str: string): boolean {
  const trimmed = str.trim();
  try {
    const withProto = trimmed.startsWith("http://") || trimmed.startsWith("https://")
      ? trimmed
      : `https://${trimmed}`;
    const parsed = new URL(withProto);
    return !!parsed.hostname && parsed.hostname.includes(".") && parsed.hostname.length > 3;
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

const Audit = () => {
  const [params] = useSearchParams();
  const { isPro, addScan, scanHistory } = useAuth();

  const [scanState, setScanState] = useState<"idle" | "scanning" | "done" | "error">("idle");
  const [steps, setSteps] = useState<ScanStep[]>(baseSteps);
  const [percent, setPercent] = useState(0);
  const [eta, setEta] = useState<number | undefined>(undefined);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<FilterValue>("all");
  const [targetUrl, setTargetUrl] = useState<string>("");
  const intervalRef = useRef<number | null>(null);

  // Initial welcome message
  const initialMessages: ChatMessageItem[] = useMemo(() => [
    {
      id: "msg-welcome",
      role: "assistant",
      author: "VibeSecurity Bot",
      timestamp: "Just now",
      content:
        "👋 **Welcome to VibeSecurity Security Audit Assistant!**\n\nGive us the link of the website or web application you want to audit for vulnerabilities, leaked API keys, and security misconfigurations. Enter your URL below to begin.",
      customComponent: (
        <div className="mt-2 space-y-2">
          <p className="text-[11px] text-neutral-400 font-medium">Or try one of our demo targets:</p>
          <div className="flex flex-wrap gap-2">
            {[
              "https://example-app.vercel.app",
              "https://ecommerce-store.netlify.app",
              "https://ai-chat-app.vercel.app",
            ].map((demo) => (
              <button
                key={demo}
                type="button"
                onClick={() => handleSendMessage(demo)}
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full border border-white/10 bg-[#161F28] hover:border-[#00D68F]/40 hover:bg-[#1E293B] text-[11px] font-mono text-neutral-300 hover:text-white transition-all cursor-pointer"
              >
                <span>{demo.replace("https://", "")}</span>
                <ExternalLink className="w-3 h-3 opacity-60" />
              </button>
            ))}
          </div>
        </div>
      ),
    },
  ], []);

  const [messages, setMessages] = useState<ChatMessageItem[]>(initialMessages);

  // Cleanup simulation interval
  useEffect(() => () => {
    if (intervalRef.current) window.clearInterval(intervalRef.current);
  }, []);

  // Handle URL params for example report or scan_id
  useEffect(() => {
    if (params.get("example") === "1") {
      setResult(EXAMPLE_REPORT);
      setScanState("done");
      setTargetUrl(EXAMPLE_REPORT.url ?? "https://example-app.vercel.app");
      setMessages([
        ...initialMessages,
        {
          id: "msg-example-user",
          role: "user",
          content: EXAMPLE_REPORT.url ?? "https://example-app.vercel.app",
          timestamp: "Just now",
        },
        {
          id: "msg-example-result",
          role: "assistant",
          author: "VibeSecurity Bot",
          timestamp: "Just now",
          content: `✅ Security audit report loaded for **${EXAMPLE_REPORT.url}** (${EXAMPLE_REPORT.findings.length} findings, Risk Score: ${EXAMPLE_REPORT.risk_score}/100):`,
          customComponent: (
            <ResultsView
              result={EXAMPLE_REPORT}
              filter="all"
              onFilter={() => {}}
              filtered={EXAMPLE_REPORT.findings}
              isPro={isPro}
              onRestart={() => handleResetChat()}
            />
          ),
        },
      ]);
    } else if (params.get("scan_id")) {
      const sid = params.get("scan_id");
      const found = scanHistory.find((s) => s.id === sid);
      if (found) {
        setResult(found.scan_result);
        setScanState("done");
        const urlStr = found.scan_result.url ?? "Saved Scan";
        setTargetUrl(urlStr);
        setMessages([
          ...initialMessages,
          {
            id: `msg-user-${sid}`,
            role: "user",
            content: urlStr,
            timestamp: "Just now",
          },
          {
            id: `msg-result-${sid}`,
            role: "assistant",
            author: "VibeSecurity Bot",
            timestamp: "Just now",
            content: `📂 Loaded saved audit for **${urlStr}** (${found.scan_result.findings.length} findings, Risk Score: ${found.scan_result.risk_score}/100):`,
            customComponent: (
              <ResultsView
                result={found.scan_result}
                filter="all"
                onFilter={() => {}}
                filtered={found.scan_result.findings}
                isPro={isPro}
                onRestart={() => handleResetChat()}
              />
            ),
          },
        ]);
      }
    }
  }, [params, scanHistory, isPro, initialMessages]);

  const startProgressSimulation = () => {
    setSteps(baseSteps.map((s) => ({ ...s, status: "pending" })));
    setPercent(0);
    setEta(45);
    let stepIdx = 0;
    let p = 0;
    setSteps((curr) => curr.map((s, i) => (i === 0 ? { ...s, status: "running" } : s)));
    intervalRef.current = window.setInterval(() => {
      p = Math.min(95, p + Math.random() * 4 + 1);
      setPercent(p);
      setEta(Math.max(1, Math.round((100 - p) * 0.5)));
      const targetStep = Math.min(baseSteps.length - 1, Math.floor((p / 100) * baseSteps.length));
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
    }, 250);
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

  const executeScan = async (cleanUrl: string) => {
    setScanState("scanning");
    setResult(null);
    setError(null);
    setTargetUrl(cleanUrl);
    startProgressSimulation();

    try {
      const data = await scanUrl(cleanUrl);
      stopProgressSimulation(true);

      setTimeout(async () => {
        setResult(data);
        setScanState("done");
        if (isPro) {
          await addScan(data, data.url);
          toast.success("Scan saved to your dashboard");
        }

        // Replace progress message with results view
        setMessages((prev) => [
          ...prev.filter((m) => m.id !== "msg-active-scan"),
          {
            id: `msg-done-${Date.now()}`,
            role: "assistant",
            author: "VibeSecurity Bot",
            timestamp: "Just now",
            content: `✅ Security audit complete for **${cleanUrl}**! Found **${data.findings.length} findings** with an overall Risk Score of **${data.risk_score}/100**.`,
            customComponent: (
              <ResultsView
                result={data}
                filter="all"
                onFilter={setFilter}
                filtered={data.findings}
                isPro={isPro}
                onRestart={() => handleResetChat()}
              />
            ),
          },
        ]);
      }, 500);
    } catch (e) {
      stopProgressSimulation(false);
      const msg = e instanceof Error ? e.message : "Scan failed";
      let displayError = `${msg}. Make sure the VibeSecurity API is running at ${API_BASE}.`;
      if (msg === "RATE_LIMIT_EXCEEDED") {
        displayError = "Too many people are scanning right now! Please wait for your free turn, or upgrade to Pro to skip the line!";
        toast.error("Free scan limit reached. Please wait or upgrade.", { duration: 5000 });
      }

      setError(displayError);
      setScanState("error");

      setMessages((prev) => [
        ...prev.filter((m) => m.id !== "msg-active-scan"),
        {
          id: `msg-error-${Date.now()}`,
          role: "assistant",
          author: "VibeSecurity Bot",
          timestamp: "Just now",
          content: `❌ Scan could not be completed for **${cleanUrl}**`,
          customComponent: (
            <Alert
              tone="danger"
              className="p-4 border-red-500/30 bg-red-500/10 shadow-lg"
              action={
                <NeonEdgeButton
                  neonColor="emerald"
                  size="sm"
                  onClick={() => executeScan(cleanUrl)}
                >
                  Try again
                </NeonEdgeButton>
              }
            >
              <AlertTitle className="font-bold text-white">Scan Failed</AlertTitle>
              <AlertDescription className="text-xs text-red-200/90 mt-1">
                {displayError}
              </AlertDescription>
            </Alert>
          ),
        },
      ]);
    }
  };

  const handleSendMessage = (content: string) => {
    if (!content.trim() || scanState === "scanning") return;

    const userText = content.trim();
    const userMsg: ChatMessageItem = {
      id: `msg-user-${Date.now()}`,
      role: "user",
      content: userText,
      timestamp: "Just now",
    };

    // 1. Check if it's a valid link
    if (!isValidUrl(userText)) {
      setMessages((prev) => [
        ...prev,
        userMsg,
        {
          id: `msg-invalid-${Date.now()}`,
          role: "assistant",
          author: "VibeSecurity Bot",
          timestamp: "Just now",
          content:
            "⚠️ **Not a correct link!** Please provide a proper website URL with a valid domain (e.g., `https://your-app.com` or `https://my-saas.vercel.app`) so we can analyze it for vulnerabilities.",
        },
      ]);
      return;
    }

    const cleanUrl = normalizeUrl(userText);

    // 2. Add user message and active scan progress component
    setMessages((prev) => [
      ...prev,
      userMsg,
      {
        id: "msg-active-scan",
        role: "assistant",
        author: "VibeSecurity Bot",
        timestamp: "Just now",
        content: `🔍 Analyzing target **${cleanUrl}**... Connecting and executing security test suite.`,
        customComponent: (
          <div className="mt-4 p-4 rounded-xl border border-white/10 bg-[#060A0E] shadow-inner">
            <ScanProgress steps={steps} percent={percent} etaSeconds={eta} />
          </div>
        ),
      },
    ]);

    // 3. Run the scan
    executeScan(cleanUrl);
  };

  const handleResetChat = () => {
    setScanState("idle");
    setResult(null);
    setError(null);
    setTargetUrl("");
    setMessages(initialMessages);
  };

  return (
    <div className="min-h-screen bg-[#060A0E]/95 text-foreground font-sans flex flex-col relative z-10">
      <NavBar />

      <main className="flex-1 container mx-auto max-w-5xl px-4 py-8 flex flex-col">
        {/* Top Header Badge */}
        <div className="mb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-primary/30 bg-primary/10 text-primary text-xs font-semibold mb-2">
              <Shield className="w-3.5 h-3.5" />
              <span>Interactive Security Scanner</span>
            </div>
            <GlitchText
              text="VibeSecurity Audit Assistant"
              variant="rgb-split"
              color1="#00D68F"
              color2="#38BDF8"
              intensity="low"
              repeatDelay={5}
              as="h1"
              className="text-3xl font-extrabold tracking-tight text-white"
            />
            <p className="text-sm text-neutral-400 mt-1">
              Send your website URL in the chat below to trigger an automated vulnerability analysis.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={handleResetChat}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full border border-white/10 bg-[#141B22] hover:bg-[#1E293B] hover:border-white/20 text-xs font-semibold text-neutral-300 hover:text-white transition-all cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>New Audit</span>
            </button>
          </div>
        </div>

        {/* Chat Component */}
        <div className="flex-1 min-h-[650px] flex flex-col rounded-[28px] border border-white/10 bg-[#0B1015]/95 shadow-2xl backdrop-blur-xl overflow-hidden">
          <Chat
            messages={messages}
            onSendMessage={handleSendMessage}
            isGenerating={scanState === "scanning"}
            headerTitle="VibeSecurity Audit Assistant"
            headerSubtitle="Automated vulnerability & cyber threat engine"
            headerModelBadge="Engine v2.4"
            composerPlaceholder="Give us your website link to check for vulnerabilities (e.g. https://your-app.com)..."
            accentColor="#00D68F"
            onClearChat={handleResetChat}
            className="h-[750px] border-none bg-transparent"
          />
        </div>
      </main>

      <Footer />
    </div>
  );
};

interface ResultsViewProps {
  result: ScanResult;
  filter: FilterValue;
  onFilter: (f: FilterValue) => void;
  filtered: Finding[];
  isPro: boolean;
  onRestart?: () => void;
}

function ResultsView({ result, filter, onFilter, filtered, isPro, onRestart }: ResultsViewProps) {
  const [activeFilter, setActiveFilter] = useState<FilterValue>(filter);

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

  const currentFiltered = useMemo(() => {
    if (activeFilter === "all") return result.findings;
    return result.findings.filter((f) => f.severity === activeFilter);
  }, [result, activeFilter]);

  const handleFilterClick = (f: FilterValue) => {
    setActiveFilter(f);
    onFilter(f);
  };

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
              <div
                key={s.key}
                className="rounded-[12px] border border-white/10 bg-[#141B22] p-2.5 text-center transition-all duration-300 hover:border-primary/30"
              >
                <div className={cn("font-mono text-xl font-bold tabular-nums", s.color)}>{s.value}</div>
                <div className="mt-0.5 text-[10px] font-semibold uppercase tracking-wider text-neutral-400">
                  {s.label}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Filters & Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {filters.map((f) => (
            <button
              key={f.id}
              onClick={() => handleFilterClick(f.id)}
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
              onClick={() => window.open(`${API_BASE}/api/v1/reports/${result.scan_id}`, "_blank")}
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
              <span>Scan Another URL</span>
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
