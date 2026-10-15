import { useMemo } from "react";
import { Link } from "react-router-dom";
import {
  Shield,
  Clock,
  AlertTriangle,
  ChevronRight,
  Plus,
  Activity,
  Github
} from "lucide-react";
import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";
import { useAuth } from "@/context/AuthContext";
import { ProLockOverlay } from "@/components/ProLockOverlay";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { AdvancedDataTable, type ColumnDef } from "@/components/ui/advanced-data-table";
import { Badge } from "@/components/ui/badge";
import { GlitchText } from "@/components/ui/glitch-text";
import { cn } from "@/lib/utils";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar
} from "recharts";
import type { SavedScan } from "@/lib/types";

// Helper to determine risk level details
function getRiskInfo(score: number) {
  if (score >= 80) return { label: "CRITICAL", color: "#FF4757", textClass: "text-severity-critical" };
  if (score >= 60) return { label: "HIGH", color: "#FF6B35", textClass: "text-severity-high" };
  if (score >= 40) return { label: "MODERATE", color: "#FFD93D", textClass: "text-severity-medium" };
  if (score >= 20) return { label: "LOW", color: "#4ECDC4", textClass: "text-severity-low" };
  return { label: "SAFE", color: "#00D68F", textClass: "text-primary" };
}

interface ScanRow {
  id: string;
  displayId: string;
  target: string;
  date: string;
  score: number;
  findings: { c?: number; h?: number; m?: number; l?: number };
  status: string;
  duration: string;
  scanId?: string;
}

export default function Dashboard() {
  const { isPro, isEnterprise, scanHistory } = useAuth();

  // --- STATS COMPUTATION ---
  const totalScans = scanHistory.length;
  
  const totalCritical = scanHistory.reduce((s, sc) => s + sc.scan_result.total_critical, 0);
  const avgRiskScore = totalScans > 0 
    ? Math.round(scanHistory.reduce((s, sc) => s + sc.scan_result.risk_score, 0) / totalScans) 
    : 0;
  const avgDuration = totalScans > 0 
    ? Math.round(scanHistory.reduce((s, sc) => s + sc.scan_result.scan_duration_seconds, 0) / totalScans) 
    : 0;
  const totalVulns = scanHistory.reduce((s, sc) => 
    s + sc.scan_result.total_critical + sc.scan_result.total_high + sc.scan_result.total_medium + sc.scan_result.total_low, 0);

  // --- LINE CHART DATA (Risk Score Trend) ---
  const trendData = useMemo(() => {
    // Take up to last 8 scans, chronological order (assuming scanHistory is newest first, so we reverse)
    const recent = [...scanHistory].slice(0, 8).reverse();
    if (recent.length === 0) {
      // Mock empty state data
      return [
        { date: "May 18", score: 60 }, { date: "May 19", score: 10 },
        { date: "May 20", score: 80 }, { date: "May 21", score: 65 },
        { date: "May 22", score: 30 }, { date: "May 23", score: 90 },
        { date: "May 24", score: 45 }, { date: "May 25", score: 75 }
      ];
    }
    return recent.map(scan => {
      const d = new Date(scan.created_at);
      return {
        date: `${d.toLocaleString('default', { month: 'short' })} ${d.getDate()}`,
        score: scan.scan_result.risk_score
      };
    });
  }, [scanHistory]);

  // --- PIE CHART DATA (Current Posture) ---
  const postureInfo = getRiskInfo(avgRiskScore);
  const pieData = [
    { name: "Score", value: avgRiskScore, fill: postureInfo.color },
    { name: "Remaining", value: 100 - avgRiskScore, fill: "rgba(255,255,255,0.05)" }
  ];

  // --- BAR CHART DATA (Findings by Category) ---
  const categoryData = useMemo(() => {
    const cats: Record<string, number> = {
      "Exposed API Keys": 0,
      "Database Security": 0,
      "Infrastructure": 0,
      "SSRF Detection": 0,
      "Information Leaks": 0,
      "Dependencies": 0,
      "Security Headers": 0,
      "CORS Config": 0
    };

    scanHistory.forEach(scan => {
      scan.scan_result.findings.forEach(f => {
        const title = f.title.toLowerCase();
        if (title.includes("key") || title.includes("secret") || title.includes("token")) cats["Exposed API Keys"]++;
        else if (title.includes("database") || title.includes("sql") || title.includes("rls")) cats["Database Security"]++;
        else if (title.includes("rate") || title.includes("s3") || title.includes("bucket")) cats["Infrastructure"]++;
        else if (title.includes("ssrf") || title.includes("request forgery")) cats["SSRF Detection"]++;
        else if (title.includes("env") || title.includes("debug") || title.includes("leak")) cats["Information Leaks"]++;
        else if (title.includes("cve") || title.includes("package") || title.includes("dependency")) cats["Dependencies"]++;
        else if (title.includes("header") || title.includes("csp") || title.includes("hsts")) cats["Security Headers"]++;
        else if (title.includes("cors")) cats["CORS Config"]++;
        else cats["Information Leaks"]++; // fallback
      });
    });

    // Convert to array and sort descending by value
    let result = Object.keys(cats).map(name => ({ name, value: cats[name] }));
    
    // If absolutely no data, provide the mock from the screenshot so it looks good when empty
    const total = result.reduce((a, b) => a + b.value, 0);
    if (total === 0) {
      result = [
        { name: "Exposed API Keys", value: 38 },
        { name: "Database Security", value: 31 },
        { name: "Infrastructure", value: 28 },
        { name: "SSRF Detection", value: 24 },
        { name: "Information Leaks", value: 22 },
        { name: "Dependencies", value: 19 },
        { name: "Security Headers", value: 16 },
        { name: "CORS Config", value: 7 },
      ];
    } else {
      result.sort((a, b) => b.value - a.value);
    }
    
    return result;
  }, [scanHistory]);

  const tableData: ScanRow[] = useMemo(() => {
    if (scanHistory.length === 0) {
      return [
        { id: "1", displayId: "SCAN-5X8K2M", target: "https://example-app.vercel.app", date: "May 25, 2026", score: 78, findings: { c: 3, h: 3, m: 3 }, status: "Complete", duration: "42s" },
        { id: "2", displayId: "SCAN-3A7J1L", target: "https://my-saas-dashboard.vercel.app", date: "May 24, 2026", score: 45, findings: { c: 1, h: 2, m: 2, l: 1 }, status: "Complete", duration: "58s" },
        { id: "3", displayId: "SCAN-9B4F6P", target: "https://ecommerce-store.netlify.app", date: "May 23, 2026", score: 92, findings: { c: 5, h: 4, m: 3, l: 1 }, status: "Complete", duration: "35s" },
        { id: "4", displayId: "SCAN-2C8H3N", target: "https://blog-platform.vercel.app", date: "May 22, 2026", score: 31, findings: { h: 1, m: 2, l: 2 }, status: "Complete", duration: "28s" },
        { id: "5", displayId: "SCAN-7D1M9R", target: "https://ai-chat-app.vercel.app", date: "May 21, 2026", score: 67, findings: { c: 2, h: 3, m: 2, l: 1 }, status: "Complete", duration: "51s" }
      ];
    }
    return scanHistory.map((scan) => {
      const r = scan.scan_result;
      const d = new Date(scan.created_at);
      const dateStr = `${d.toLocaleString('default', { month: 'short' })} ${d.getDate()}, ${d.getFullYear()}`;
      return {
        id: scan.id,
        scanId: scan.id,
        displayId: `SCAN-${scan.id.slice(0, 6).toUpperCase()}`,
        target: r.url || "Code Scan",
        date: dateStr,
        score: r.risk_score,
        findings: {
          c: r.total_critical,
          h: r.total_high,
          m: r.total_medium,
          l: r.total_low,
        },
        status: "Complete",
        duration: `${r.scan_duration_seconds.toFixed(0)}s`,
      };
    });
  }, [scanHistory]);

  const columns: ColumnDef<ScanRow>[] = useMemo(() => [
    {
      id: "displayId",
      header: "Scan ID",
      accessorKey: "displayId",
      sortable: true,
      cell: ({ row }) => (
        <span className="font-mono text-primary text-xs font-semibold hover:underline">
          {row.scanId ? (
            <Link to={`/audit?scan_id=${row.scanId}`}>{row.displayId}</Link>
          ) : (
            <Link to="/audit">{row.displayId}</Link>
          )}
        </span>
      ),
    },
    {
      id: "target",
      header: "Target URL / Asset",
      accessorKey: "target",
      sortable: true,
      cell: ({ row }) => (
        <span className="text-xs text-neutral-300 font-mono truncate max-w-[200px] block" title={row.target}>
          {row.target}
        </span>
      ),
    },
    {
      id: "date",
      header: "Date",
      accessorKey: "date",
      sortable: true,
      cell: ({ row }) => (
        <span className="text-xs text-neutral-400">{row.date}</span>
      ),
    },
    {
      id: "score",
      header: "Risk Score",
      accessorKey: "score",
      sortable: true,
      align: "center",
      cell: ({ row }) => {
        const info = getRiskInfo(row.score);
        return (
          <span
            className="text-xs font-bold font-mono px-2 py-0.5 rounded-full border border-current/20 bg-current/10"
            style={{ color: info.color }}
          >
            {row.score}
          </span>
        );
      },
    },
    {
      id: "findings",
      header: "Vulnerability Breakdown",
      cell: ({ row }) => {
        const { c, h, m, l } = row.findings;
        const isClean = !c && !h && !m && !l;
        if (isClean) {
          return (
            <Badge variant="soft" tone="success" className="text-[10px] h-5">
              Clean
            </Badge>
          );
        }
        return (
          <div className="flex gap-1.5 text-[10px] font-bold">
            {c ? <span className="rounded bg-red-500/15 border border-red-500/30 px-1.5 py-0.5 text-red-400">{c}C</span> : null}
            {h ? <span className="rounded bg-orange-500/15 border border-orange-500/30 px-1.5 py-0.5 text-orange-400">{h}H</span> : null}
            {m ? <span className="rounded bg-amber-500/15 border border-amber-500/30 px-1.5 py-0.5 text-amber-400">{m}M</span> : null}
            {l ? <span className="rounded bg-sky-500/15 border border-sky-500/30 px-1.5 py-0.5 text-sky-400">{l}L</span> : null}
          </div>
        );
      },
    },
    {
      id: "status",
      header: "Status",
      accessorKey: "status",
      sortable: true,
      cell: () => (
        <Badge variant="soft" tone="success" dot pulse className="text-[10px] font-semibold h-5">
          Complete
        </Badge>
      ),
    },
    {
      id: "duration",
      header: "Duration",
      accessorKey: "duration",
      sortable: true,
      align: "right",
      cell: ({ row }) => (
        <span className="text-xs text-neutral-400 font-mono">{row.duration}</span>
      ),
    },
  ], []);

  if (!isPro) {
    return (
      <div className="min-h-screen bg-[#060A0E]/95 text-foreground flex flex-col font-sans">
        <NavBar />
        <div className="flex-1 flex flex-col items-center justify-center p-6 text-center animate-fade-in-up relative z-10">
          <div className="mb-6 flex h-16 w-16 items-center justify-center overflow-hidden rounded-full shadow-glow">
            <img src="/logo.png" alt="Logo" className="h-full w-full object-cover" />
          </div>
          <GlitchText
            text="Advanced Dashboard"
            variant="rgb-split"
            color1="#00D68F"
            color2="#38BDF8"
            intensity="medium"
            repeatDelay={4}
            as="h1"
            className="text-3xl font-extrabold tracking-tight text-white mb-2"
          />
          <p className="text-[#8B8BA7] max-w-md mx-auto mb-8">
            Detailed security analytics, scan history, and trend reports are available on Pro and Enterprise plans.
          </p>
          <div className="flex flex-col sm:flex-row gap-4">
            <NeonEdgeButton
              as={Link}
              to="/login?plan=pro"
              neonColor="emerald"
              size="lg"
            >
              Upgrade to Pro
            </NeonEdgeButton>
            <NeonEdgeButton
              as={Link}
              to="/login?plan=enterprise"
              neonColor="amber"
              size="lg"
            >
              View Enterprise
            </NeonEdgeButton>
          </div>
        </div>
        <Footer />
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#060A0E]/95 text-foreground font-sans">
      <NavBar />
      
      <div className="container mx-auto px-6 py-12 relative">
        <div className="transition-all duration-300">
          
          {/* HEADER */}
          <div className="mb-10 flex flex-col justify-between gap-4 md:flex-row md:items-end">
            <div>
              <GlitchText
                text="Dashboard"
                variant="rgb-split"
                color1="#00D68F"
                color2="#38BDF8"
                intensity="low"
                repeatDelay={5}
                as="h1"
                className="text-4xl font-extrabold tracking-tight text-white"
              />
              <p className="mt-2 text-muted-foreground">Your security posture overview and scan history.</p>
            </div>
            <NeonEdgeButton
              as={Link}
              to="/audit"
              neonColor="emerald"
              size="md"
              className="gap-2"
            >
              <Plus className="h-4 w-4" /> New Scan
            </NeonEdgeButton>
          </div>

          {/* CRITICAL SECURITY ALERT */}
          {totalCritical > 0 && (
            <div className="mb-6">
              <Alert
                tone="danger"
                className="p-4 border-red-500/30 bg-red-500/10 shadow-lg shadow-red-950/20"
                action={
                  <NeonEdgeButton
                    as={Link}
                    to="/audit"
                    neonColor="emerald"
                    size="sm"
                  >
                    Start Remediation
                  </NeonEdgeButton>
                }
              >
                <AlertTitle className="text-sm font-bold text-white">
                  {totalCritical} Critical Security {totalCritical > 1 ? "Issues" : "Issue"} Detected
                </AlertTitle>
                <AlertDescription className="text-xs text-red-200/85 mt-0.5">
                  Your codebase has critical vulnerabilities requiring immediate patching to prevent exploit attempts.
                </AlertDescription>
              </Alert>
            </div>
          )}

          {/* 4 STATS CARDS */}
          <div className="mb-6 grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
            {/* Total Scans */}
            <div className="flex flex-col justify-between rounded-[20px] border border-border bg-[#111118]/80 p-5 transition-all duration-300 hover:border-primary/40 hover:shadow-[0_0_20px_-8px_rgba(0,214,143,0.3)] backdrop-blur-sm">
              <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                TOTAL SCANS
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-primary/10 text-primary">
                  <Shield className="h-3.5 w-3.5" />
                </div>
              </div>
              <div className="mt-4">
                <span className="text-3xl font-bold">{totalScans || 28}</span>
                <p className="mt-1 text-xs font-medium text-primary">+8 this month</p>
              </div>
            </div>
            
            {/* Avg Risk Score */}
            <div className="flex flex-col justify-between rounded-[20px] border border-border bg-[#111118]/80 p-5 transition-all duration-300 hover:border-primary/40 hover:shadow-[0_0_20px_-8px_rgba(0,214,143,0.3)] backdrop-blur-sm">
              <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                AVG RISK SCORE
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-primary/10 text-primary">
                  <Shield className="h-3.5 w-3.5" />
                </div>
              </div>
              <div className="mt-4">
                <span className="text-3xl font-bold">{totalScans > 0 ? avgRiskScore : 51}</span>
                <p className="mt-1 text-xs font-medium text-muted-foreground">-8% vs last month</p>
              </div>
            </div>

            {/* Critical Issues */}
            <div className="flex flex-col justify-between rounded-[20px] border border-border bg-[#111118]/80 p-5 transition-all duration-300 hover:border-severity-critical/40 hover:shadow-[0_0_20px_-8px_rgba(255,71,87,0.2)] backdrop-blur-sm">
              <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                CRITICAL ISSUES
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-severity-critical/10 text-severity-critical">
                  <AlertTriangle className="h-3.5 w-3.5" />
                </div>
              </div>
              <div className="mt-4">
                <span className="text-3xl font-bold">{totalScans > 0 ? totalCritical : 14}</span>
                <p className="mt-1 text-xs font-medium text-severity-critical">Needs attention</p>
              </div>
            </div>

            {/* Avg Duration */}
            <div className="flex flex-col justify-between rounded-[20px] border border-border bg-[#111118]/80 p-5 transition-all duration-300 hover:border-primary/40 hover:shadow-[0_0_20px_-8px_rgba(0,214,143,0.3)] backdrop-blur-sm">
              <div className="flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                AVG DURATION
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-primary/10 text-primary">
                  <Clock className="h-3.5 w-3.5" />
                </div>
              </div>
              <div className="mt-4">
                <span className="text-3xl font-bold">{totalScans > 0 ? avgDuration : 38}s</span>
                <p className="mt-1 text-xs font-medium text-primary">Across all scans</p>
              </div>
            </div>
          </div>

          {/* MIDDLE ROW: Trend & Posture */}
          <div className="mb-6 grid gap-6 lg:grid-cols-3">
            {/* Line Chart */}
            <div className="flex flex-col rounded-[20px] border border-border bg-[#111118]/80 p-6 lg:col-span-2 backdrop-blur-sm">
              <h3 className="text-sm font-bold">Risk Score Trend</h3>
              <p className="text-xs text-muted-foreground">Last {trendData.length} scans / 7 days</p>
              <div className="mt-6 h-[250px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={trendData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgba(255,255,255,0.05)" />
                    <XAxis 
                      dataKey="date" 
                      axisLine={false} 
                      tickLine={false} 
                      tick={{ fill: '#8B8BA7', fontSize: 10 }}
                      dy={10}
                    />
                    <YAxis 
                      axisLine={false} 
                      tickLine={false} 
                      tick={{ fill: '#8B8BA7', fontSize: 10 }} 
                      domain={[0, 100]}
                      ticks={[0, 25, 50, 75, 100]}
                    />
                    <RechartsTooltip 
                      contentStyle={{ backgroundColor: '#16161F', border: '1px solid #1E1E2E', borderRadius: '8px' }}
                      itemStyle={{ color: '#00D68F' }}
                    />
                    <Line 
                      type="monotone" 
                      dataKey="score" 
                      stroke="#00D68F" 
                      strokeWidth={3}
                      dot={{ r: 4, fill: '#00D68F', strokeWidth: 0 }}
                      activeDot={{ r: 6, strokeWidth: 0 }}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Donut Chart */}
            <div className="flex flex-col items-center justify-center rounded-[20px] border border-border bg-[#111118]/80 p-6 backdrop-blur-sm">
              <div className="w-full text-left">
                <h3 className="text-sm font-bold">Current Posture</h3>
              </div>
              <div className="relative mt-8 flex h-[200px] w-[200px] items-center justify-center">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={pieData}
                      cx="50%"
                      cy="50%"
                      innerRadius={70}
                      outerRadius={85}
                      startAngle={90}
                      endAngle={-270}
                      dataKey="value"
                      stroke="none"
                      cornerRadius={10}
                    >
                      {pieData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.fill} />
                      ))}
                    </Pie>
                  </PieChart>
                </ResponsiveContainer>
                {/* Center text */}
                <div className="absolute inset-0 flex flex-col items-center justify-center pt-2">
                  <span className="text-3xl font-bold">{totalScans > 0 ? avgRiskScore : 51}</span>
                </div>
              </div>
              <div className="mt-2 text-center">
                <span className={cn("text-xs font-bold tracking-widest", postureInfo.textClass)}>
                  {postureInfo.label}
                </span>
                <p className="mt-4 text-[11px] text-muted-foreground">
                  Based on {totalScans || 28} scans<br />
                  {totalVulns || 184} total vulnerabilities found
                </p>
              </div>
            </div>
          </div>

          {/* FINDINGS BY CATEGORY (Bar Chart) */}
          <div className="mb-6 rounded-[20px] border border-border bg-[#111118]/80 p-6 backdrop-blur-sm">
            <h3 className="text-sm font-bold">Findings by Category</h3>
            <p className="text-xs text-muted-foreground mb-6">Distribution across all scans</p>
            <div className="h-[280px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryData} layout="vertical" margin={{ top: 0, right: 30, left: 40, bottom: 0 }}>
                  <XAxis type="number" hide />
                  <YAxis 
                    type="category" 
                    dataKey="name" 
                    axisLine={false} 
                    tickLine={false} 
                    tick={{ fill: '#8B8BA7', fontSize: 11 }}
                    width={130}
                  />
                  <RechartsTooltip 
                    cursor={{ fill: 'rgba(255,255,255,0.02)' }}
                    contentStyle={{ backgroundColor: '#16161F', border: '1px solid #1E1E2E', borderRadius: '8px' }}
                  />
                  <Bar dataKey="value" fill="#00D68F" radius={[0, 4, 4, 0]} barSize={14} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* CONTINUOUS MONITORING */}
          <div className="mb-6 rounded-[20px] border border-border bg-[#111118]/80 p-6 relative overflow-hidden backdrop-blur-sm">
            {!isEnterprise && (
              <ProLockOverlay
                featureName="Continuous Monitoring"
                plan="enterprise"
                redirectPlan="enterprise"
              />
            )}
            <div className="flex items-center justify-between mb-6">
              <div>
                <h3 className="text-sm font-bold flex items-center gap-2">
                  <Github className="h-4 w-4 text-primary" />
                  GitHub Repository Monitoring
                </h3>
                <Alert
                  tone="warning"
                  className="mt-3 py-2 px-3 border-amber-500/30 bg-amber-500/10 max-w-md"
                >
                  <AlertDescription className="text-xs text-amber-300 font-medium">
                    Note: GitHub monitoring is available for public and open-source repositories.
                  </AlertDescription>
                </Alert>
              </div>
              <div className="flex items-center gap-3">
                <span className="text-xs font-semibold text-primary">Active</span>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input type="checkbox" defaultChecked className="sr-only peer" disabled={!isEnterprise} />
                  <div className="w-9 h-5 bg-[#1E1E2E] peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-primary"></div>
                </label>
              </div>
            </div>
            
            <div className="grid gap-6 md:grid-cols-3">
              <div className="rounded-lg border border-border/50 bg-background/50 p-4">
                <p className="text-xs text-muted-foreground uppercase tracking-wider font-semibold mb-2">Connected Repo</p>
                <p className="text-sm font-bold text-white flex items-center gap-2">
                  <Github className="h-4 w-4 text-muted-foreground" /> acme-corp/frontend
                </p>
                <p className="text-xs text-muted-foreground mt-1">Last scanned 2h ago</p>
              </div>
              <div className="rounded-lg border border-border/50 bg-background/50 p-4">
                <p className="text-xs text-muted-foreground uppercase tracking-wider font-semibold mb-2">Next Automated Scan</p>
                <p className="text-lg font-bold">in 22h 00m</p>
                <p className="text-xs text-muted-foreground mt-1">Daily schedule</p>
              </div>
              <div className="rounded-lg border border-border/50 bg-background/50 p-4">
                <p className="text-xs text-muted-foreground uppercase tracking-wider font-semibold mb-2">Vulnerabilities Found</p>
                <p className="text-lg font-bold text-severity-medium">3</p>
                <p className="text-xs text-muted-foreground mt-1">Needs attention</p>
              </div>
            </div>
          </div>

          {/* RECENT SCANS ADVANCED DATA TABLE */}
          <div className="rounded-2xl border border-white/10 bg-[#111118]/90 p-6 shadow-2xl backdrop-blur-xl">
            <AdvancedDataTable<ScanRow>
              title="Recent Security Scans"
              searchPlaceholder="Filter scans by ID, target URL, or status..."
              data={tableData}
              columns={columns}
              defaultPageSize={5}
              accentColor="#00D68F"
              className="border border-white/5 bg-transparent"
            />
          </div>
          
        </div>
      </div>
      <Footer />
    </div>
  );
}
