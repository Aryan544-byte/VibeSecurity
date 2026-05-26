import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Globe,
  Code2,
  Database,
  KeyRound,
  Shield,
  HelpCircle,
  Loader2,
  AlertCircle,
  Sparkles,
  Search,
  Server,
  FileText,
  Box,
  Check,
  Play
} from "lucide-react";
import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";
import { RiskGauge } from "@/components/RiskGauge";
import { FindingCard } from "@/components/FindingCard";
import { ScanProgress, type ScanStep } from "@/components/ScanProgress";
import { SeverityBadge } from "@/components/SeverityBadge";
import { ProLockOverlay } from "@/components/ProLockOverlay";
import { scanCode, scanUrl, API_BASE } from "@/lib/api";
import { EXAMPLE_REPORT } from "@/lib/exampleReport";
import type { Finding, ScanResult, Severity } from "@/lib/types";
import { cn } from "@/lib/utils";
import { toast } from "sonner";
import { useAuth } from "@/context/AuthContext";
import { AdBanner } from "@/components/AdBanner";

type Tab = "url" | "code" | "schema" | "env";
type CodeSubTab = "rls" | "firebase" | "api" | "schema" | "env";

const allTabs: { id: Tab; label: string; icon: typeof Globe; proOnly: boolean }[] = [
  { id: "url", label: "URL Scan", icon: Globe, proOnly: false },
  { id: "code", label: "Code Paste", icon: Code2, proOnly: true },
  { id: "schema", label: "Schema", icon: Database, proOnly: true },
  { id: "env", label: "Env Vars", icon: KeyRound, proOnly: true },
];

const baseSteps: ScanStep[] = [
  { label: "Connecting to target...", status: "pending" },
  { label: "Downloading JS bundles...", status: "pending" },
  { label: "Scanning for exposed API keys...", status: "pending" },
  { label: "Auditing security headers...", status: "pending" },
  { label: "Probing rate limits...", status: "pending" },
  { label: "Running AI analysis...", status: "pending" },
];

type FilterValue = "all" | Severity;

const configItems = [
  { id: "keys", icon: KeyRound, title: "Exposed API Keys", desc: "Scan JS bundles for leaked secret keys" },
  { id: "database", icon: Database, title: "Database Security", desc: "Test RLS/Firebase rule misconfigurations" },
  { id: "infrastructure", icon: Server, title: "Infrastructure Flaws", desc: "Rate limits, open S3 buckets, wildcard CORS" },
  { id: "ssrf", icon: Shield, title: "SSRF Detection", desc: "Server-side request forgery vulnerabilities" },
  { id: "jwt", icon: KeyRound, title: "JWT Analysis", desc: "Broken or weak JWT token configurations" },
  { id: "pathTraversal", icon: FileText, title: "Path Traversal", desc: "Directory traversal and file inclusion attacks" },
  { id: "sca", icon: Box, title: "Dependency Audit", desc: "Outdated NPM packages with known CVEs" },
  { id: "leaks", icon: FileText, title: "Information Leaks", desc: ".env files, debug modes, stack traces" },
  { id: "cors", icon: Globe, title: "CORS Config", desc: "Cross-origin resource sharing misconfigs" },
  { id: "headers", icon: Shield, title: "Security Headers", desc: "Missing CSP, HSTS, X-Frame-Options" },
] as const;

const Audit = () => {
  const [params] = useSearchParams();
  const { isPro, addScan, scanHistory } = useAuth();

  const [tab, setTab] = useState<Tab>("url");
  const [url, setUrl] = useState("");
  
  const [showConfig, setShowConfig] = useState(true);
  const [toggles, setToggles] = useState<Record<string, boolean>>(
    configItems.reduce((acc, item) => ({ ...acc, [item.id]: true }), {})
  );

  const [codeSub, setCodeSub] = useState<CodeSubTab>("rls");
  const [codeValues, setCodeValues] = useState<Record<CodeSubTab, string>>({
    rls: "",
    firebase: "",
    api: "",
    schema: "",
    env: "",
  });

  const [scanState, setScanState] = useState<"idle" | "scanning" | "done" | "error">("idle");
  const [steps, setSteps] = useState<ScanStep[]>(baseSteps);
  const [percent, setPercent] = useState(0);
  const [eta, setEta] = useState<number | undefined>(undefined);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<FilterValue>("all");
  const intervalRef = useRef<number | null>(null);

  useEffect(() => {
    if (params.get("example") === "1") {
      setResult(EXAMPLE_REPORT);
      setScanState("done");
      setUrl(EXAMPLE_REPORT.url ?? "");
    } else if (params.get("scan_id")) {
      const sid = params.get("scan_id");
      const found = scanHistory.find((s) => s.id === sid);
      if (found) {
        setResult(found.scan_result);
        setScanState("done");
        setUrl(found.scan_result.url ?? "");
      }
    }
  }, [params, scanHistory]);

  useEffect(() => () => { if (intervalRef.current) window.clearInterval(intervalRef.current); }, []);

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

  const handleUrlScan = async () => {
    if (!url.trim()) {
      toast.error("Enter a URL to scan");
      return;
    }
    setScanState("scanning");
    setResult(null);
    setError(null);
    startProgressSimulation();
    try {
      const data = await scanUrl(url.trim());
      stopProgressSimulation(true);
      setTimeout(async () => {
        setResult(data);
        setScanState("done");
        if (isPro) {
          await addScan(data, data.url);
          toast.success("Scan saved to your dashboard");
        }
        setTimeout(() => {
          document.getElementById("results-section")?.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 100);
      }, 350);
    } catch (e) {
      stopProgressSimulation(false);
      const msg = e instanceof Error ? e.message : "Scan failed";
      if (msg === "RATE_LIMIT_EXCEEDED") {
        setError("Too many people are scanning right now! Please wait for your free turn, or upgrade to Pro to skip the line!");
        toast.error("Free scan limit reached. Please wait or upgrade.", { duration: 5000 });
      } else {
        setError(`${msg}. Make sure the VibeSecurity API is running at ${API_BASE}.`);
      }
      setScanState("error");
    }
  };

  const handleCodeScan = async () => {
    setScanState("scanning");
    setResult(null);
    setError(null);
    startProgressSimulation();
    try {
      const data = await scanCode({
        rls_sql: codeValues.rls || undefined,
        firebase_rules: codeValues.firebase || undefined,
        api_route_code: codeValues.api || undefined,
        schema_sql: codeValues.schema || undefined,
        env_var_names: codeValues.env || undefined,
      });
      stopProgressSimulation(true);
      setTimeout(async () => {
        setResult(data);
        setScanState("done");
        if (isPro) {
          await addScan(data, `Code Scan — ${new Date().toLocaleString()}`);
          toast.success("Scan saved to your dashboard");
        }
        setTimeout(() => {
          document.getElementById("results-section")?.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 100);
      }, 350);
    } catch (e) {
      stopProgressSimulation(false);
      const msg = e instanceof Error ? e.message : "Scan failed";
      if (msg === "RATE_LIMIT_EXCEEDED") {
        setError("Too many people are scanning right now! Please wait for your free turn, or upgrade to Pro to skip the line!");
        toast.error("Free scan limit reached. Please wait or upgrade.", { duration: 5000 });
      } else {
        setError(`${msg}. Make sure the VibeSecurity API is running at ${API_BASE}.`);
      }
      setScanState("error");
    }
  };

  const filtered = useMemo(() => {
    if (!result) return [];
    if (filter === "all") return result.findings;
    return result.findings.filter((f) => f.severity === filter);
  }, [result, filter]);

  const enabledCount = Object.values(toggles).filter(Boolean).length;

  return (
    <div className="min-h-screen bg-background">
      <NavBar />
      <div className="container mx-auto max-w-5xl px-4 py-12">
        
        {/* TOP SECTION: Header & Tabs */}
        <div className="mb-10">
          <h1 className="text-3xl font-bold text-foreground">Security Scan</h1>
          <p className="mt-2 text-muted-foreground">
            Enter a target URL and select which checks to run. VibeSecurity will analyze your application for vulnerabilities.
          </p>
        </div>

        {/* Tab Selector */}
        <div className="mb-6 flex space-x-6 border-b border-border/60 pb-2">
          {allTabs.map((t) => {
            const active = tab === t.id;
            const locked = t.proOnly && !isPro;
            return (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={cn(
                  "relative pb-2 text-sm font-semibold transition-colors",
                  active ? "text-primary" : locked ? "text-muted-foreground/40 cursor-not-allowed" : "text-muted-foreground hover:text-foreground"
                )}
                disabled={locked}
              >
                <div className="flex items-center gap-2">
                  <t.icon className="h-4 w-4" />
                  {t.label}
                  {locked && <span className="ml-1 text-[10px]">🔒</span>}
                </div>
                {active && (
                  <div className="absolute -bottom-[9px] left-0 right-0 h-0.5 bg-primary" />
                )}
              </button>
            );
          })}
        </div>

        {/* INPUT BAR */}
        {tab === "url" && (
          <div className="mb-6 flex gap-4">
            <div className="relative flex-1">
              <Search className="absolute left-4 top-1/2 h-5 w-5 -translate-y-1/2 text-muted-foreground" />
              <input
                type="url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://your-app.com"
                className="h-14 w-full rounded-xl border border-border bg-card/50 pl-12 pr-4 text-foreground placeholder:text-muted-foreground/60 outline-none transition-all focus:border-primary focus:bg-card"
                onKeyDown={(e) => e.key === "Enter" && handleUrlScan()}
              />
            </div>
            <button
              onClick={handleUrlScan}
              disabled={scanState === "scanning"}
              className="flex h-14 items-center gap-2 rounded-md bg-primary px-8 font-bold text-primary-foreground transition-all hover:bg-primary-glow disabled:opacity-60"
            >
              {scanState === "scanning" ? <Loader2 className="h-5 w-5 animate-spin" /> : <Play className="h-5 w-5 fill-current" />}
              Start Scan
            </button>
          </div>
        )}

        {/* CODE/SCHEMA/ENV INPUTS */}
        {tab !== "url" && (
          <div className="mb-6 space-y-4">
            {tab === "code" && (
              <div className="flex flex-wrap gap-2">
                {(
                  [
                    { k: "rls" as const, l: "RLS SQL" },
                    { k: "firebase" as const, l: "Firebase" },
                    { k: "api" as const, l: "API Route" },
                    { k: "schema" as const, l: "Schema SQL" },
                    { k: "env" as const, l: "Env Names" },
                  ] as const
                ).map((s) => (
                  <button
                    key={s.k}
                    onClick={() => setCodeSub(s.k)}
                    className={cn(
                      "rounded-md px-3 py-1.5 text-xs font-semibold transition-colors",
                      codeSub === s.k
                        ? "bg-primary/20 text-primary-glow border border-primary/30"
                        : "border border-border text-muted-foreground hover:text-foreground"
                    )}
                  >
                    {s.l}
                  </button>
                ))}
              </div>
            )}
            <div className="relative flex gap-4">
               <textarea
                value={tab === "schema" ? codeValues.schema : tab === "env" ? codeValues.env : codeValues[codeSub]}
                onChange={(e) => {
                  if (tab === "schema") setCodeValues((v) => ({ ...v, schema: e.target.value }));
                  else if (tab === "env") setCodeValues((v) => ({ ...v, env: e.target.value }));
                  else setCodeValues((v) => ({ ...v, [codeSub]: e.target.value }));
                }}
                spellCheck={false}
                placeholder={tab === "schema" ? "create table users (...);" : tab === "env" ? "OPENAI_API_KEY\nDATABASE_URL" : `Paste your ${codeSub.toUpperCase()} code here...`}
                className="scrollbar-thin h-40 w-full resize-y rounded-xl border border-border bg-card/50 p-4 font-mono text-sm leading-relaxed text-foreground placeholder:text-muted-foreground/40 outline-none transition-all focus:border-primary focus:bg-card"
              />
              <button
                onClick={handleCodeScan}
                disabled={scanState === "scanning"}
                className="flex h-14 shrink-0 items-center gap-2 rounded-md bg-primary px-8 font-bold text-primary-foreground transition-all hover:bg-primary-glow disabled:opacity-60"
              >
                {scanState === "scanning" ? <Loader2 className="h-5 w-5 animate-spin" /> : <Play className="h-5 w-5 fill-current" />}
                Analyze
              </button>
            </div>
          </div>
        )}

        {/* SCAN CONFIGURATION */}
        <div className="mb-12 overflow-hidden rounded-xl border border-border bg-[#16161F]/80">
          <div className="flex items-center justify-between border-b border-border/40 p-4">
            <h3 className="font-semibold text-foreground">Scan Configuration</h3>
            <div className="flex items-center gap-4">
              <span className="text-xs text-muted-foreground">{enabledCount}/{configItems.length} checks enabled</span>
              <button
                onClick={() => setShowConfig(!showConfig)}
                className="text-xs font-semibold text-muted-foreground hover:text-foreground transition-colors"
              >
                {showConfig ? "Hide" : "Show"}
              </button>
            </div>
          </div>
          
          {showConfig && (
            <div className="grid grid-cols-1 gap-4 p-6 md:grid-cols-2">
              {configItems.map((item) => (
                <button
                  key={item.id}
                  onClick={() => setToggles(t => ({ ...t, [item.id]: !t[item.id] }))}
                  className="flex items-start gap-4 rounded-lg border border-transparent p-3 text-left transition-colors hover:bg-white/[0.02] hover:border-border/50"
                >
                  <div className={cn(
                    "mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded border transition-colors",
                    toggles[item.id] ? "border-primary bg-primary text-primary-foreground" : "border-border bg-background-secondary"
                  )}>
                    {toggles[item.id] && <Check className="h-3 w-3" strokeWidth={3} />}
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <item.icon className="h-4 w-4 text-muted-foreground/70" />
                      <span className="font-semibold text-foreground text-sm">{item.title}</span>
                    </div>
                    <p className="mt-1 text-xs text-muted-foreground/70">{item.desc}</p>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* RESULTS AREA */}
        <div id="results-section" className="min-h-[400px]">
          {scanState === "idle" && !result && (
            <div className="flex h-full flex-col items-center justify-center py-20 text-center opacity-60">
              <Shield className="mb-4 h-12 w-12 text-muted-foreground" />
              <p className="text-muted-foreground">Ready to analyze your application.</p>
            </div>
          )}
          
          {scanState === "scanning" && (
            <div className="flex min-h-[300px] items-center justify-center">
              <ScanProgress steps={steps} percent={percent} etaSeconds={eta} />
            </div>
          )}
          
          {scanState === "error" && (
            <div className="flex min-h-[300px] flex-col items-center justify-center text-center animate-fade-in">
              <div className="flex h-16 w-16 items-center justify-center rounded-2xl border border-severity-critical/40 bg-severity-critical/10">
                <AlertCircle className="h-8 w-8 text-severity-critical" />
              </div>
              <h3 className="mt-4 text-lg font-bold">Scan failed</h3>
              <p className="mt-2 max-w-md text-sm text-muted-foreground">{error}</p>
              <button
                onClick={() => setScanState("idle")}
                className="mt-4 rounded-lg border border-border bg-secondary px-4 py-2 text-sm font-semibold hover:border-primary/60"
              >
                Try again
              </button>
            </div>
          )}
          
          {scanState === "done" && result && (
            <ResultsView
              result={result}
              filter={filter}
              onFilter={setFilter}
              filtered={filtered}
              isPro={isPro}
            />
          )}
        </div>
      </div>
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
}

function ResultsView({ result, filter, onFilter, filtered, isPro }: ResultsViewProps) {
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

  return (
    <div className="space-y-6 animate-fade-in">
      <AdBanner />
      {/* Risk score header */}
      <div className="grid gap-6 rounded-2xl border border-border bg-card/60 p-6 backdrop-blur-md md:grid-cols-[auto_1fr]">
        <RiskGauge score={result.risk_score} level={result.risk_level} />
        <div className="flex flex-col justify-center gap-4">
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <span className="rounded-md border border-border bg-background-secondary/60 px-2 py-1">
              Scan {result.scan_id.slice(0, 8)}
            </span>
            {result.url && (
              <span className="truncate max-w-[200px] sm:max-w-md rounded-md border border-border bg-background-secondary/60 px-2 py-1 font-mono">
                {result.url}
              </span>
            )}
            <span className="rounded-md border border-border bg-background-secondary/60 px-2 py-1">
              {result.scan_duration_seconds.toFixed(2)}s
            </span>
            {result.js_bundles_scanned !== undefined && (
              <span className="rounded-md border border-border bg-background-secondary/60 px-2 py-1">
                {result.js_bundles_scanned} bundles
              </span>
            )}
            {result.endpoints_discovered !== undefined && (
              <span className="rounded-md border border-border bg-background-secondary/60 px-2 py-1">
                {result.endpoints_discovered} endpoints
              </span>
            )}
            {result.ai_enhanced && (
              <span className="inline-flex items-center gap-1 rounded-md border border-primary/40 bg-primary/10 px-2 py-1 text-primary-glow">
                <Sparkles className="h-3 w-3" /> AI enhanced × {result.ai_enhanced_count ?? 0}
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {stats.map((s) => (
              <div
                key={s.key}
                className="rounded-xl border border-border bg-background-secondary/60 p-3 text-center"
              >
                <div className={cn("font-mono text-2xl font-bold tabular-nums", s.color)}>{s.value}</div>
                <div className="mt-0.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                  {s.label}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Filters & Actions */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-2">
          {filters.map((f) => (
            <button
              key={f.id}
              onClick={() => onFilter(f.id)}
              className={cn(
                "rounded-full border px-3 py-1 text-xs font-semibold transition-all",
                filter === f.id
                  ? "border-primary bg-primary/15 text-primary-glow shadow-glow-sm"
                  : "border-border bg-background-secondary/60 text-muted-foreground hover:text-foreground"
              )}
            >
              {f.label}
              {f.id !== "all" && (
                <span className="ml-1 text-muted-foreground/70">
                  {result.findings.filter((x) => x.severity === f.id).length}
                </span>
              )}
            </button>
          ))}
        </div>
        {isPro && (
          <button
            onClick={() => window.open(`${API_BASE}/api/v1/reports/${result.scan_id}`, "_blank")}
            className="flex items-center gap-1.5 rounded-lg border border-primary/40 bg-primary/10 px-3 py-1.5 text-xs font-semibold text-primary-glow transition-all hover:bg-primary/20"
          >
            Download PDF Report
          </button>
        )}
      </div>

      {/* Findings */}
      {filtered.length === 0 ? (
        <div className="rounded-2xl border border-border bg-card/40 p-12 text-center">
          <SeverityBadge severity="info" className="mx-auto" />
          <p className="mt-3 text-sm text-muted-foreground">No findings in this category. Nice.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((f, i) => (
            <FindingCard key={f.id + i} finding={f} index={i} isPro={isPro} />
          ))}
        </div>
      )}
    </div>
  );
}

export default Audit;
