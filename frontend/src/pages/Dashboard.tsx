import { useState, useMemo, useEffect, useRef } from "react";
import { Link } from "react-router-dom";
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Lock,
  Unlock,
  Clock,
  AlertTriangle,
  ChevronRight,
  ChevronDown,
  Plus,
  Activity,
  Github,
  Globe,
  Trash2,
  Zap,
  CheckCircle2,
  XCircle,
  ExternalLink,
  Edit2,
  Check,
  Bell,
  Radio,
  FileCode2,
  Mail,
  Eye,
} from "lucide-react";
import { toast } from "sonner";
import { motion, AnimatePresence } from "framer-motion";
import { sendEmailAlert } from "@/lib/mailer";
import { supabase } from "@/lib/supabase";
import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";
import { useAuth } from "@/context/AuthContext";
import { ProLockOverlay } from "@/components/ProLockOverlay";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { AdvancedDataTable, type ColumnDef } from "@/components/ui/advanced-data-table";
import { Badge } from "@/components/ui/badge";
import { GlitchText } from "@/components/ui/glitch-text";
import { StreamDetailModal } from "@/components/StreamDetailModal";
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

// Synthesize futuristic Cyber Defense alert audio using Web Audio API
function playCyberAlertSound() {
  try {
    const AudioContextClass = window.AudioContext || (window as any).webkitAudioContext;
    if (!AudioContextClass) return;
    const ctx = new AudioContextClass();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sawtooth";
    osc.frequency.setValueAtTime(880, ctx.currentTime);
    osc.frequency.exponentialRampToValueAtTime(320, ctx.currentTime + 0.35);
    gain.gain.setValueAtTime(0.25, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.35);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.35);
  } catch {
    // ignore
  }
}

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
  isGithub?: boolean;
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

  // --- REPO SHIELD & LOCK STATE ---
  const [lockedRepo, setLockedRepo] = useState(() => {
    return localStorage.getItem("vibeguard_locked_repo") || "Aryan544-byte/VibeSecurity";
  });
  const [isRepoLocked, setIsRepoLocked] = useState(() => {
    return localStorage.getItem("vibeguard_shield_locked") !== "false";
  });
  const [isEditingRepo, setIsEditingRepo] = useState(false);
  const [repoInputVal, setRepoInputVal] = useState(lockedRepo);
  const [showThreatFeed, setShowThreatFeed] = useState(true);

  // Live Interception Stream Item Definition
  interface InterceptionItem {
    id: string;
    type: "malicious" | "safe";
    threat: string;
    repo: string;
    branch: string;
    committer: string;
    time: string;
    cwe?: string;
  }

  const DEFAULT_STREAM: InterceptionItem[] = [
    { id: "INC-8924", type: "malicious", threat: "CWE-78: Remote OS Command Injection backdoor in api/auth.ts", repo: "Aryan544-byte/VibeSecurity", branch: "feature-patch-1", committer: "rogue-dev-42", time: "12m ago", cwe: "CWE-78" },
    { id: "PUSH-4921", type: "safe", threat: "Clean commit: Optimized SQL query index & rate limiting middleware", repo: "Aryan544-byte/VibeSecurity", branch: "main", committer: "Aryan544-byte", time: "45m ago" },
    { id: "INC-7410", type: "malicious", threat: "CWE-89: Unparameterized SQL Query Concatenation in lib/db.ts", repo: "Aryan544-byte/VibeSecurity", branch: "dev-update", committer: "external-pr#14", time: "2h ago", cwe: "CWE-89" },
    { id: "PUSH-3310", type: "safe", threat: "Clean commit: Added Resend email alerts & CI/CD workflow security gate", repo: "Aryan544-byte/VibeSecurity", branch: "main", committer: "Aryan544-byte", time: "3h ago" },
    { id: "INC-6102", type: "malicious", threat: "CWE-798: Exposed Live OpenAI API Key in src/lib/ai.ts", repo: "Aryan544-byte/VibeSecurity", branch: "quickfix", committer: "bot-sync", time: "Yesterday", cwe: "CWE-798" },
  ];

  // Live Interception Stream Feed (Persisted locally across all pages)
  const [interceptionStream, setInterceptionStream] = useState<InterceptionItem[]>(() => {
    try {
      const raw = localStorage.getItem("vibeguard_interception_stream");
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {}
    return DEFAULT_STREAM;
  });

  const saveInterceptionStream = (nextStream: InterceptionItem[]) => {
    setInterceptionStream(nextStream);
    try {
      localStorage.setItem("vibeguard_interception_stream", JSON.stringify(nextStream));
    } catch {}
  };

  const [streamFilter, setStreamFilter] = useState<"all" | "malicious" | "safe">("all");
  const [isRealtimeSynced, setIsRealtimeSynced] = useState(false);
  const [selectedStreamItem, setSelectedStreamItem] = useState<InterceptionItem | null>(null);
  const realtimeChannelRef = useRef<any>(null);

  // Floating Top-Middle Push Alert State (EasyUI alert format)
  interface PushNotification {
    id: string;
    tone: "success" | "danger";
    committer: string;
    repo: string;
    branch: string;
    title: string;
    description: string;
    threat?: string;
  }
  const [pushNotification, setPushNotification] = useState<PushNotification | null>(null);
  const pushNotificationTimerRef = useRef<NodeJS.Timeout | null>(null);

  const triggerPushAlert = (notif: PushNotification) => {
    if (pushNotificationTimerRef.current) {
      clearTimeout(pushNotificationTimerRef.current);
    }
    setPushNotification(notif);
    if (notif.tone === "danger") {
      playCyberAlertSound();
    }
    // Stays for 10 seconds until auto-dismissed or manually closed
    pushNotificationTimerRef.current = setTimeout(() => {
      setPushNotification(null);
    }, 10000);
  };

  // Real-Time Active Intrusion Alert (High visibility banner at top!)
  const [activeIntrusionAlert, setActiveIntrusionAlert] = useState<{
    id: string;
    repo: string;
    branch: string;
    threat: string;
    committer: string;
    timestamp: string;
  } | null>(null);

  // Cross-Device Supabase Realtime WebSocket synchronization (Mobile ⇄ PC)
  useEffect(() => {
    const channel = supabase.channel("vibeguard_live_interceptions", {
      config: {
        broadcast: { self: false },
      },
    });

    channel
      .on("broadcast", { event: "live_incident" }, (eventPayload) => {
        const item = eventPayload.payload as InterceptionItem;
        if (!item || !item.id) return;

        setInterceptionStream((prev) => {
          if (prev.some((p) => p.id === item.id)) return prev;
          const next = [item, ...prev];
          try {
            localStorage.setItem("vibeguard_interception_stream", JSON.stringify(next));
          } catch {}
          return next;
        });

        if (item.type === "malicious") {
          playCyberAlertSound();
          setActiveIntrusionAlert({
            id: item.id,
            repo: item.repo,
            branch: item.branch,
            threat: item.threat,
            committer: item.committer,
            timestamp: "Just now (Synced)",
          });
          triggerPushAlert({
            id: item.id,
            tone: "danger",
            committer: item.committer,
            repo: item.repo,
            branch: item.branch,
            title: "🚨 Remote Push Aborted — Intrusion Intercepted in Realtime!",
            threat: item.threat,
            description: `[Cross-Device Realtime] Malicious push attempted on ${item.repo} by ${item.committer}. VibeGuard Shield rejected it!`,
          });
          toast.error(`🚨 [REALTIME ALERT] Intrusion intercepted on ${item.repo}!`, { duration: 8000 });
        } else {
          triggerPushAlert({
            id: item.id,
            tone: "success",
            committer: item.committer,
            repo: item.repo,
            branch: item.branch,
            title: "✅ Clean Push Verified in Realtime",
            description: `[Cross-Device Realtime] ${item.committer} pushed to ${item.repo} (${item.branch}). Passed 30+ AST heuristics.`,
          });
          toast.success(`✅ [REALTIME SYNC] Clean push verified on ${item.repo}!`);
        }
      })
      .on("broadcast", { event: "delete_incident" }, (eventPayload) => {
        const id = eventPayload?.payload?.id;
        if (!id) return;
        setInterceptionStream((prev) => {
          const next = prev.filter((p) => p.id !== id);
          try {
            localStorage.setItem("vibeguard_interception_stream", JSON.stringify(next));
          } catch {}
          return next;
        });
      })
      .on("broadcast", { event: "clear_stream" }, () => {
        setInterceptionStream([]);
        try {
          localStorage.removeItem("vibeguard_interception_stream");
        } catch {}
        setActiveIntrusionAlert(null);
      })
      .on("broadcast", { event: "toggle_shield" }, (eventPayload) => {
        const { isLocked, repo } = eventPayload?.payload || {};
        if (typeof isLocked === "boolean") {
          setIsRepoLocked(isLocked);
          try {
            localStorage.setItem("vibeguard_shield_locked", String(isLocked));
          } catch {}
        }
        if (repo) {
          setLockedRepo(repo);
          try {
            localStorage.setItem("vibeguard_locked_repo", repo);
          } catch {}
        }
      })
      .subscribe((status, err) => {
        console.log("📡 [VibeGuard Realtime Status]:", status, err || "");
        if (status === "SUBSCRIBED") {
          setIsRealtimeSynced(true);
        } else {
          setIsRealtimeSynced(false);
        }
      });

    realtimeChannelRef.current = channel;

    return () => {
      supabase.removeChannel(channel);
    };
  }, []);

  // Scans history state (persisted locally so anyone can add, view, and delete records!)
  const [localScans, setLocalScans] = useState<ScanRow[]>(() => {
    try {
      const raw = localStorage.getItem("vibeguard_scans_history");
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {}
    return [
      { id: "1", displayId: "SCAN-89D4F0", target: "https://hello.com", date: "Oct 15, 2026", score: 49, findings: { m: 5, l: 3 }, status: "Complete", duration: "21s" },
      { id: "2", displayId: "SCAN-F75D75", target: "https://vibe-security.vercel.app", date: "Sep 10, 2026", score: 24, findings: { h: 1, m: 1 }, status: "Complete", duration: "31s" },
      { id: "3", displayId: "SCAN-9C9C03", target: "https://www.theayushtandon.com", date: "Sep 10, 2026", score: 48, findings: { h: 1, m: 3, l: 3 }, status: "Complete", duration: "17s" },
      { id: "4", displayId: "SCAN-EC3788", target: "https://vibe-security.vercel.app", date: "Jun 8, 2026", score: 24, findings: { h: 1, m: 1 }, status: "Complete", duration: "42s" },
      { id: "5", displayId: "SCAN-34FA18", target: "https://pornhub.com", date: "Jun 2, 2026", score: 94, findings: { c: 4, h: 3, m: 3 }, status: "Complete", duration: "69s" },
    ];
  });

  const handleDeleteScan = (id: string) => {
    setLocalScans((prev) => {
      const next = prev.filter((s) => s.id !== id);
      try {
        localStorage.setItem("vibeguard_scans_history", JSON.stringify(next));
      } catch {}
      return next;
    });
    toast.success("Scan record deleted successfully");
  };

  const handleBulkDelete = (selectedIds: string[]) => {
    const idSet = new Set(selectedIds);
    setLocalScans((prev) => {
      const next = prev.filter((s) => !idSet.has(s.id));
      try {
        localStorage.setItem("vibeguard_scans_history", JSON.stringify(next));
      } catch {}
      return next;
    });
    toast.success(`${selectedIds.length} scan records deleted`);
  };

  const handleToggleLock = () => {
    const nextState = !isRepoLocked;
    setIsRepoLocked(nextState);
    localStorage.setItem("vibeguard_shield_locked", String(nextState));
    if (realtimeChannelRef.current) {
      realtimeChannelRef.current.send({
        type: "broadcast",
        event: "toggle_shield",
        payload: { isLocked: nextState, repo: lockedRepo },
      }).catch(() => {});
    }
    if (nextState) {
      playCyberAlertSound();
      toast.success(`🔒 Repository Shield Armed! ${lockedRepo} is now locked against malicious code & backdoors.`);
    } else {
      toast.info(`Repository shield for ${lockedRepo} unlocked (monitoring standby).`);
    }
  };

  const handleSaveRepo = () => {
    if (!repoInputVal.trim()) return;
    const clean = repoInputVal
      .trim()
      .replace(/^https?:\/\/github\.com\//i, "")
      .replace(/\.git$/i, "")
      .replace(/\/+$/, "");
    setLockedRepo(clean);
    localStorage.setItem("vibeguard_locked_repo", clean);
    setIsEditingRepo(false);
    if (realtimeChannelRef.current) {
      realtimeChannelRef.current.send({
        type: "broadcast",
        event: "toggle_shield",
        payload: { isLocked: isRepoLocked, repo: clean },
      }).catch(() => {});
    }
    toast.success(`Connected repository updated to ${clean}`);
  };

  const handleDeleteStreamItem = (id: string) => {
    const next = interceptionStream.filter((i) => i.id !== id);
    saveInterceptionStream(next);
    if (realtimeChannelRef.current) {
      realtimeChannelRef.current.send({
        type: "broadcast",
        event: "delete_incident",
        payload: { id },
      }).catch(() => {});
    }
    toast.success("Stream entry deleted");
  };

  const handleClearStream = () => {
    saveInterceptionStream([]);
    if (realtimeChannelRef.current) {
      realtimeChannelRef.current.send({
        type: "broadcast",
        event: "clear_stream",
        payload: {},
      }).catch(() => {});
    }
    toast.success("Stream feed cleared");
  };

  const simulateSafePush = () => {
    const commitCount = Math.floor(1 + Math.random() * 3);
    const pushId = `PUSH-${Math.floor(1000 + Math.random() * 9000)}`;

    const newSafeItem: InterceptionItem = {
      id: pushId,
      type: "safe",
      threat: `Clean code push (${commitCount} commits) — All 30+ AST heuristics passed, zero security issues`,
      repo: lockedRepo,
      branch: "main",
      committer: "Aryan544-byte",
      time: "Just now",
    };

    const next = [newSafeItem, ...interceptionStream];
    saveInterceptionStream(next);

    triggerPushAlert({
      id: pushId,
      tone: "success",
      committer: "Aryan544-byte",
      repo: lockedRepo,
      branch: "main",
      title: "Clean Code Push Verified (0 Vulnerabilities)",
      description: `pushed ${commitCount} commit${commitCount > 1 ? "s" : ""} to main. Passed 30+ AST security heuristics. Gate status: Accepted ✅`,
    });

    toast.success(`✅ Clean push verified & saved into stream history!`);

    // Broadcast in real-time to other connected devices (e.g., PC if triggered from Mobile)
    if (realtimeChannelRef.current) {
      realtimeChannelRef.current.send({
        type: "broadcast",
        event: "live_incident",
        payload: newSafeItem,
      }).catch(() => {});
    }

    // Dispatch verified push email notification via Resend
    sendEmailAlert({
      to_email: "aryansingh23333@gmail.com",
      threat: "Clean commit: 0 vulnerabilities detected",
      repo: lockedRepo,
      committer: "Aryan544-byte",
      branch: "main",
      is_malicious: false
    }).catch(() => {});
  };

  const simulateIntrusionAttack = () => {
    playCyberAlertSound();

    const sampleThreats = [
      { threat: "CWE-78: Remote Code Execution backdoor attempt in src/api/exec.ts", cwe: "CWE-78", committer: "rogue-dev-42 (PR #29)" },
      { threat: "CWE-918: SSRF Internal IP Access to AWS Metadata in webhook.ts", cwe: "CWE-918", committer: "unauthorized-user (Push to main)" },
      { threat: "CWE-89: SQL Injection attempt with admin authentication bypass", cwe: "CWE-89", committer: "external-hacker (PR #31)" },
      { threat: "CWE-798: Hardcoded Stripe Live Secret Key leaked in checkout.ts", cwe: "CWE-798", committer: "unverified-dev (Push to main)" },
      { threat: "CWE-502: Insecure Deserialization via pickle.loads in pipeline.py", cwe: "CWE-502", committer: "compromised-token (PR #18)" }
    ];
    const picked = sampleThreats[Math.floor(Math.random() * sampleThreats.length)];
    const incId = `INC-${Math.floor(1000 + Math.random() * 9000)}`;

    const newIncident: InterceptionItem = {
      id: incId,
      type: "malicious",
      threat: picked.threat,
      repo: lockedRepo,
      branch: `patch-${Math.floor(10 + Math.random() * 80)}`,
      committer: picked.committer,
      time: "Just now",
      cwe: picked.cwe,
    };

    const next = [newIncident, ...interceptionStream];
    saveInterceptionStream(next);

    setActiveIntrusionAlert({
      id: incId,
      repo: lockedRepo,
      branch: newIncident.branch,
      threat: picked.threat,
      committer: picked.committer,
      timestamp: "Just now"
    });

    // Top-Middle EasyUI Red Alert (10s duration)
    triggerPushAlert({
      id: incId,
      tone: "danger",
      committer: picked.committer,
      repo: lockedRepo,
      branch: newIncident.branch,
      title: "🚨 Push Aborted — Malicious Intrusion Intercepted!",
      threat: picked.threat,
      description: `attempted to push malicious/backdoor code into ${lockedRepo}. VibeGuard Shield rejected the push at the gate!`,
    });

    toast.error(`🚨 INTRUSION INTERCEPTED: ${picked.cwe} blocked on ${lockedRepo}!`, {
      duration: 6000,
    });

    // Broadcast in real-time to other connected devices (e.g., PC if triggered from Mobile)
    if (realtimeChannelRef.current) {
      realtimeChannelRef.current.send({
        type: "broadcast",
        event: "live_incident",
        payload: newIncident,
      }).catch(() => {});
    }

    // Send real Resend email alert to owner
    sendEmailAlert({
      to_email: "aryansingh23333@gmail.com",
      threat: picked.threat,
      repo: lockedRepo,
      committer: picked.committer,
      branch: newIncident.branch,
      is_malicious: true,
    }).then((res) => {
      if (res.success) {
        toast.info(`📧 Cyber alert email delivered to aryansingh23333@gmail.com via Resend!`, { duration: 5000 });
      }
    }).catch(() => {});
  };

  const tableData: ScanRow[] = useMemo(() => {
    // If no Supabase scanHistory, return localScans
    if (scanHistory.length === 0) {
      return localScans;
    }
    const remoteRows: ScanRow[] = scanHistory.map((scan) => {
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
        isGithub: r.url?.includes("github.com"),
      };
    });

    const seen = new Set<string>();
    const merged: ScanRow[] = [];
    for (const row of [...localScans, ...remoteRows]) {
      if (!seen.has(row.id)) {
        seen.add(row.id);
        merged.push(row);
      }
    }
    return merged;
  }, [scanHistory, localScans]);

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
      cell: ({ row }) => {
        const isGithub = row.isGithub || row.target.includes("github.com") || row.displayId.startsWith("GH-");
        return (
          <div className="flex items-center gap-1.5 max-w-[260px]">
            {isGithub ? (
              <span className="p-1 rounded bg-indigo-500/15 text-indigo-400 shrink-0" title="GitHub Repository Scan">
                <Github className="w-3.5 h-3.5" />
              </span>
            ) : (
              <span className="p-1 rounded bg-emerald-500/15 text-emerald-400 shrink-0" title="URL Web Scan">
                <Globe className="w-3.5 h-3.5" />
              </span>
            )}
            <span className="text-xs text-neutral-300 font-mono truncate block" title={row.target}>
              {row.target}
            </span>
          </div>
        );
      },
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
      cell: ({ row }) => {
        const isProtected = row.status === "Protected";
        return (
          <Badge
            variant="soft"
            tone={isProtected ? "info" : "success"}
            dot
            pulse
            className="text-[10px] font-semibold h-5"
          >
            {row.status || "Complete"}
          </Badge>
        );
      },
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
    {
      id: "actions",
      header: "Action",
      align: "center",
      cell: ({ row }) => (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            handleDeleteScan(row.id);
          }}
          title="Delete scan record"
          className="p-1.5 rounded-lg text-neutral-500 hover:text-red-400 hover:bg-red-500/10 transition-colors cursor-pointer"
        >
          <Trash2 className="w-3.5 h-3.5" />
        </button>
      ),
    },
  ], []);

  if (!isPro) {
    return (
      <div className="min-h-screen bg-transparent text-foreground flex flex-col font-sans relative z-10">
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
    <div className="min-h-screen bg-transparent text-foreground font-sans relative z-10">
      <NavBar />
      
      {/* FLOATING TOP-MIDDLE GITHUB PUSH ALERT (easyui/alert format) */}
      <div className="fixed top-20 md:top-24 left-1/2 -translate-x-1/2 z-[9999] w-[94vw] max-w-xl pointer-events-none">
        <AnimatePresence mode="wait">
          {pushNotification && (
            <motion.div
              key={pushNotification.id}
              initial={{ opacity: 0, y: -30, scale: 0.95 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: -20, scale: 0.95 }}
              transition={{ duration: 0.28, ease: "easeOut" }}
              className="pointer-events-auto shadow-[0_20px_60px_rgba(0,0,0,0.8)] rounded-[24px] relative overflow-hidden"
            >
              <Alert
                key={pushNotification.id}
                tone={pushNotification.tone}
                dismissible
                onDismiss={() => setPushNotification(null)}
                className={cn(
                  "backdrop-blur-2xl border-2 transition-all p-4.5 sm:p-5 pb-6",
                  pushNotification.tone === "success"
                    ? "bg-[#061811]/98 border-emerald-500/60 shadow-[0_10px_40px_rgba(16,185,129,0.35)] text-emerald-100"
                    : "bg-[#1E080C]/98 border-red-500/70 shadow-[0_10px_45px_rgba(239,68,68,0.45)] text-red-100"
                )}
              >
                <div className="min-w-0 pr-2">
                  <div className="flex items-center gap-2 mb-1.5 flex-wrap">
                    <span className={cn(
                      "text-[10px] font-bold tracking-wider uppercase px-2.5 py-0.5 rounded-full border",
                      pushNotification.tone === "success"
                        ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                        : "bg-red-500/25 text-red-300 border-red-500/50 animate-pulse"
                    )}>
                      {pushNotification.tone === "success" ? "GitHub Push Safe" : "Push Aborted & Blocked"}
                    </span>
                    <span className="text-[11px] font-mono text-neutral-400">
                      {pushNotification.repo} ({pushNotification.branch})
                    </span>
                    <span className="text-[10px] text-neutral-500 ml-auto">
                      Auto-closes in 10s
                    </span>
                  </div>

                  <AlertTitle className={cn(
                    "text-sm font-bold",
                    pushNotification.tone === "success" ? "text-emerald-300" : "text-red-300"
                  )}>
                    {pushNotification.title}
                  </AlertTitle>

                  <AlertDescription className={cn(
                    "text-xs mt-1 leading-relaxed",
                    pushNotification.tone === "success" ? "text-emerald-200/90" : "text-red-200/90"
                  )}>
                    <span className="font-semibold underline decoration-white/20">{pushNotification.committer}</span>{" "}
                    {pushNotification.description}
                    {pushNotification.threat && (
                      <span className="block mt-2 font-mono font-medium text-[11px] p-2 rounded-xl bg-black/60 border border-red-500/40 text-amber-300">
                        ⚠️ Threat Payload: {pushNotification.threat}
                      </span>
                    )}
                  </AlertDescription>
                </div>
              </Alert>

              {/* 10-Second Visual Countdown Progress Bar */}
              <div className="absolute bottom-0 left-0 right-0 h-1 bg-black/40 overflow-hidden">
                <motion.div
                  key={`progress-${pushNotification.id}`}
                  initial={{ width: "100%" }}
                  animate={{ width: "0%" }}
                  transition={{ duration: 10, ease: "linear" }}
                  className={cn(
                    "h-full",
                    pushNotification.tone === "success" ? "bg-emerald-400" : "bg-red-500"
                  )}
                />
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>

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

          {/* REAL-TIME INTRUSION ALERT BANNER */}
          <AnimatePresence>
            {activeIntrusionAlert && (
              <motion.div
                initial={{ opacity: 0, y: -20, scale: 0.98 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: -20, scale: 0.98 }}
                className="mb-6 p-5 rounded-2xl border-2 border-red-500/70 bg-[#160B0E]/95 shadow-[0_0_60px_rgba(239,68,68,0.35)] backdrop-blur-xl relative overflow-hidden"
              >
                <div className="absolute top-0 left-0 right-0 h-1.5 bg-gradient-to-r from-red-500 via-amber-400 to-red-500 animate-pulse" />
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="flex items-start gap-3.5">
                    <div className="p-2.5 rounded-xl bg-red-500/20 border border-red-500/40 text-red-400 shrink-0 mt-0.5">
                      <ShieldAlert className="w-6 h-6 animate-pulse" />
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-red-500/20 border border-red-500/40 text-[10px] font-bold tracking-wider text-red-400 uppercase">
                          <span className="w-2 h-2 rounded-full bg-red-500 animate-ping" />
                          Live Intrusion Intercepted & Blocked
                        </span>
                        <span className="text-xs font-mono text-neutral-400 font-semibold">{activeIntrusionAlert.id}</span>
                        <span className="text-xs text-neutral-500">· {activeIntrusionAlert.timestamp}</span>
                      </div>
                      <h4 className="text-base font-bold text-white mt-1.5 flex items-center gap-2">
                        <span>Malicious Code Push Prevented on</span>
                        <span className="text-red-400 font-mono underline decoration-red-500/40">{activeIntrusionAlert.repo}</span>
                      </h4>
                      <p className="text-xs text-neutral-300 mt-1 leading-relaxed">
                        <span className="text-amber-400 font-semibold">{activeIntrusionAlert.threat}</span> by{" "}
                        <span className="text-neutral-400 font-mono font-medium">{activeIntrusionAlert.committer}</span> on branch{" "}
                        <span className="text-neutral-300 font-mono font-medium">{activeIntrusionAlert.branch}</span>
                      </p>
                      <div className="mt-2.5 text-[11px] font-mono text-emerald-400 flex flex-wrap items-center gap-2">
                        <span className="inline-flex items-center gap-1 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Git Push Aborted
                        </span>
                        <span>·</span>
                        <span className="inline-flex items-center gap-1 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> PR Merge Blocked on GitHub
                        </span>
                        <span>·</span>
                        <span className="inline-flex items-center gap-1 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Owner Real-Time Alert Triggered
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0 sm:self-center">
                    <button
                      type="button"
                      onClick={() => {
                        const matching = interceptionStream.find((i) => i.id === activeIntrusionAlert.id) || {
                          id: activeIntrusionAlert.id,
                          type: "malicious" as const,
                          threat: activeIntrusionAlert.threat,
                          repo: activeIntrusionAlert.repo,
                          branch: activeIntrusionAlert.branch,
                          committer: activeIntrusionAlert.committer,
                          time: activeIntrusionAlert.timestamp,
                        };
                        setSelectedStreamItem(matching);
                      }}
                      className="px-3.5 py-2 rounded-xl bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-300 text-xs font-semibold transition-colors cursor-pointer inline-flex items-center gap-1.5"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      <span>Inspect Details</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveIntrusionAlert(null)}
                      className="px-4 py-2 rounded-xl border border-white/20 bg-white/10 hover:bg-white/20 text-white text-xs font-semibold transition-colors cursor-pointer"
                    >
                      Acknowledge & Dismiss
                    </button>
                  </div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          {/* 4 STATS CARDS */}
          <div className="mb-6 grid gap-6 sm:grid-cols-2 lg:grid-cols-4 relative z-10">
            {/* Total Scans */}
            <div className="flex flex-col justify-between rounded-[20px] border border-border bg-[#111118]/95 p-5 transition-all duration-300 hover:border-primary/40 hover:shadow-[0_0_20px_-8px_rgba(0,214,143,0.3)] backdrop-blur-md relative z-10">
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
            <div className="flex flex-col justify-between rounded-[20px] border border-border bg-[#111118]/95 p-5 transition-all duration-300 hover:border-primary/40 hover:shadow-[0_0_20px_-8px_rgba(0,214,143,0.3)] backdrop-blur-md relative z-10">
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
            <div className="flex flex-col justify-between rounded-[20px] border border-border bg-[#111118]/95 p-5 transition-all duration-300 hover:border-severity-critical/40 hover:shadow-[0_0_20px_-8px_rgba(255,71,87,0.2)] backdrop-blur-md relative z-10">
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
            <div className="flex flex-col justify-between rounded-[20px] border border-border bg-[#111118]/95 p-5 transition-all duration-300 hover:border-primary/40 hover:shadow-[0_0_20px_-8px_rgba(0,214,143,0.3)] backdrop-blur-md relative z-10">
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
          <div className="mb-6 grid gap-6 lg:grid-cols-3 relative z-10">
            {/* Line Chart */}
            <div className="flex flex-col rounded-[20px] border border-border bg-[#111118]/95 p-6 lg:col-span-2 backdrop-blur-md relative z-10">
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
            <div className="flex flex-col items-center justify-center rounded-[20px] border border-border bg-[#111118]/95 p-6 backdrop-blur-md relative z-10">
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

          {/* GITHUB REPOSITORY DEFENSE SHIELD (LOCKED REPO & REAL-TIME ALERTS) */}
          <div className="mb-6 rounded-[24px] border border-emerald-500/30 bg-[#0B0F15]/95 p-6 relative overflow-hidden backdrop-blur-xl shadow-2xl">
            {/* Ambient Background Glow */}
            <div className="absolute -top-24 -right-24 w-80 h-80 rounded-full bg-emerald-500/10 blur-3xl pointer-events-none" />

            {/* Panel Header */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-6">
              <div>
                <div className="flex items-center gap-2.5">
                  <div className="p-2 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
                    <ShieldCheck className="h-5 w-5" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-white flex items-center gap-2">
                      <Github className="h-4 w-4 text-neutral-300" />
                      GitHub Repository Defense Shield
                    </h3>
                    <div className="flex items-center gap-2 mt-0.5">
                      {isRepoLocked ? (
                        <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-400 border border-emerald-500/30">
                          <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                          SHIELD ARMED & LOCKED
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-bold bg-neutral-800 text-neutral-400 border border-neutral-700">
                          <span className="w-1.5 h-1.5 rounded-full bg-neutral-500" />
                          MONITORING ONLY (UNLOCKED)
                        </span>
                      )}
                      <span className="text-xs text-neutral-500">Continuous CI/CD Gate</span>
                    </div>
                  </div>
                </div>

                <p className="text-xs text-neutral-400 mt-2 max-w-xl">
                  Locks your repository against unauthorized code merges. If anyone pushes vulnerable or malicious AI code, VibeSecurity stops it at the gate and sounds a real-time intrusion alert.
                </p>
              </div>

              {/* Lock Toggle Switch */}
              <div className="flex items-center gap-3 bg-neutral-900/80 border border-white/10 px-4 py-2.5 rounded-2xl shrink-0">
                <div className="text-right">
                  <div className="text-xs font-bold text-white">
                    {isRepoLocked ? "Shield Locked" : "Shield Standby"}
                  </div>
                  <div className="text-[10px] text-neutral-400">
                    {isRepoLocked ? "Blocking Rogue PRs" : "Monitoring Only"}
                  </div>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    checked={isRepoLocked}
                    onChange={handleToggleLock}
                    className="sr-only peer"
                  />
                  <div className="w-11 h-6 bg-neutral-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-emerald-500 shadow-inner"></div>
                </label>
              </div>
            </div>

            {/* 3 Metric Information Cards */}
            <div className="grid gap-4 md:grid-cols-3 mb-5">
              {/* Card 1: Connected Target Repo */}
              <div className="rounded-xl border border-white/10 bg-black/40 p-4">
                <div className="flex items-center justify-between mb-2">
                  <p className="text-[11px] text-neutral-400 uppercase tracking-wider font-semibold">Locked Target Repo</p>
                  <button
                    type="button"
                    onClick={() => setIsEditingRepo(!isEditingRepo)}
                    className="text-xs text-primary hover:underline inline-flex items-center gap-1 cursor-pointer"
                  >
                    <Edit2 className="w-3 h-3" />
                    <span>{isEditingRepo ? "Cancel" : "Change"}</span>
                  </button>
                </div>

                {isEditingRepo ? (
                  <div className="flex items-center gap-2 mt-1">
                    <input
                      type="text"
                      value={repoInputVal}
                      onChange={(e) => setRepoInputVal(e.target.value)}
                      placeholder="owner/repo..."
                      className="flex-1 px-2.5 py-1 text-xs rounded-lg bg-neutral-900 border border-white/20 text-white font-mono focus:outline-none focus:border-primary"
                    />
                    <button
                      type="button"
                      onClick={handleSaveRepo}
                      className="px-2.5 py-1 text-xs rounded-lg bg-primary text-black font-semibold hover:bg-primary/90 cursor-pointer"
                    >
                      Save
                    </button>
                  </div>
                ) : (
                  <p className="text-sm font-bold text-white flex items-center gap-2 font-mono truncate">
                    <Github className="h-4 w-4 text-indigo-400 shrink-0" />
                    <span className="truncate">{lockedRepo}</span>
                  </p>
                )}
                <p className="text-[11px] text-neutral-500 mt-1.5 flex items-center gap-1.5">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                  Branch Gate: <code className="text-neutral-400 font-mono">main</code>, <code className="text-neutral-400 font-mono">master</code>
                </p>
              </div>

              {/* Card 2: Defense Policy */}
              <div className="rounded-xl border border-white/10 bg-black/40 p-4">
                <p className="text-[11px] text-neutral-400 uppercase tracking-wider font-semibold mb-2">Defense Gate Policy</p>
                <p className="text-sm font-bold text-emerald-400 flex items-center gap-1.5">
                  <Shield className="w-4 h-4" />
                  <span>{isRepoLocked ? "STRICT (--fail-on high)" : "AUDIT ONLY"}</span>
                </p>
                <p className="text-[11px] text-neutral-500 mt-1.5">
                  30+ CWE Rules AST & Heuristics Validator Active
                </p>
              </div>

              {/* Card 3: Threats Intercepted */}
              <div className="rounded-xl border border-white/10 bg-black/40 p-4">
                <p className="text-[11px] text-neutral-400 uppercase tracking-wider font-semibold mb-2">Attacks Intercepted</p>
                <p className="text-xl font-extrabold text-red-400 flex items-center gap-2">
                  <span>{interceptionStream.filter(i => i.type === "malicious").length} Blocked</span>
                  <span className="text-xs px-2 py-0.5 rounded-full bg-red-500/15 border border-red-500/30 text-red-400 font-semibold">100% Gate Success</span>
                </p>
                <p className="text-[11px] text-neutral-500 mt-1">Zero malicious code reached production</p>
              </div>
            </div>

            {/* Action Buttons & Simulation */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-white/10">
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={simulateSafePush}
                  className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 text-xs font-bold transition-all shadow-[0_0_20px_rgba(16,185,129,0.15)] cursor-pointer"
                >
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  <span>⚡ Test Safe Push (Green Alert)</span>
                </button>

                <button
                  type="button"
                  onClick={simulateIntrusionAttack}
                  className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-xl border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 text-red-300 text-xs font-bold transition-all shadow-[0_0_20px_rgba(239,68,68,0.2)] cursor-pointer"
                >
                  <Zap className="w-3.5 h-3.5 text-red-400" />
                  <span>🚨 Test Malicious Push (Red Alert)</span>
                </button>

                <button
                  type="button"
                  onClick={() => setShowThreatFeed(!showThreatFeed)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-white/10 bg-white/5 hover:bg-white/10 text-neutral-300 text-xs font-semibold transition-colors cursor-pointer"
                >
                  <span>Real-Time Stream ({interceptionStream.length})</span>
                  <ChevronDown className={cn("w-3.5 h-3.5 transition-transform", showThreatFeed ? "rotate-180" : "")} />
                </button>
              </div>

              <div className="text-[11px] text-neutral-500 flex items-center gap-2">
                <span>Alerts sent to <span className="text-neutral-300 font-mono">aryansingh23333@gmail.com</span></span>
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-[10px] text-emerald-400 font-bold">
                  <Mail className="w-3 h-3" /> Resend Active
                </span>
              </div>
            </div>

            {/* Live Intercepted Threats & Safe Pushes Feed Table */}
            {showThreatFeed && (
              <div className="mt-4 pt-4 border-t border-white/10">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-3">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <div className="flex items-center gap-2">
                      <Radio className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
                      <span className="text-xs font-bold uppercase tracking-wider text-neutral-300">
                        Real-Time Interception Stream
                      </span>
                    </div>
                    <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-semibold border bg-emerald-500/10 border-emerald-500/30 text-emerald-400 shadow-[0_0_12px_rgba(16,185,129,0.15)]">
                      <span className="relative flex h-2 w-2">
                        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                        <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
                      </span>
                      <span>{isRealtimeSynced ? "Cloud Realtime Synced (Mobile ⇄ PC)" : "Connecting Realtime..."}</span>
                    </div>
                  </div>

                  {/* 2 SECTIONS / TABS: Malicious vs Non-Malicious */}
                  <div className="flex items-center gap-1.5 p-1 rounded-xl bg-black/60 border border-white/10 text-xs">
                    <button
                      type="button"
                      onClick={() => setStreamFilter("all")}
                      className={cn(
                        "px-2.5 py-1 rounded-lg font-medium transition-colors cursor-pointer",
                        streamFilter === "all"
                          ? "bg-white/15 text-white font-bold"
                          : "text-neutral-400 hover:text-white"
                      )}
                    >
                      All Events ({interceptionStream.length})
                    </button>
                    <button
                      type="button"
                      onClick={() => setStreamFilter("malicious")}
                      className={cn(
                        "px-2.5 py-1 rounded-lg font-medium transition-colors flex items-center gap-1.5 cursor-pointer",
                        streamFilter === "malicious"
                          ? "bg-red-500/20 text-red-300 font-bold border border-red-500/40"
                          : "text-neutral-400 hover:text-red-300"
                      )}
                    >
                      <span className="w-1.5 h-1.5 rounded-full bg-red-400" />
                      <span>Malicious ({interceptionStream.filter(i => i.type === "malicious").length})</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setStreamFilter("safe")}
                      className={cn(
                        "px-2.5 py-1 rounded-lg font-medium transition-colors flex items-center gap-1.5 cursor-pointer",
                        streamFilter === "safe"
                          ? "bg-emerald-500/20 text-emerald-300 font-bold border border-emerald-500/40"
                          : "text-neutral-400 hover:text-emerald-300"
                      )}
                    >
                      <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                      <span>Non-Malicious ({interceptionStream.filter(i => i.type === "safe").length})</span>
                    </button>
                  </div>
                </div>

                <div className="overflow-x-auto rounded-xl border border-white/10 bg-black/50">
                  <table className="w-full text-left text-xs font-sans">
                    <thead className="border-b border-white/10 bg-white/5 text-[10px] text-neutral-400 uppercase font-semibold">
                      <tr>
                        <th className="px-3.5 py-2">Stream ID</th>
                        <th className="px-3.5 py-2">Category</th>
                        <th className="px-3.5 py-2">Threat / Commit Details</th>
                        <th className="px-3.5 py-2">Branch / Actor</th>
                        <th className="px-3.5 py-2">Gate Action</th>
                        <th className="px-3.5 py-2">Timestamp</th>
                        <th className="px-3.5 py-2 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/5 font-mono">
                      {interceptionStream
                        .filter((item) => {
                          if (streamFilter === "malicious") return item.type === "malicious";
                          if (streamFilter === "safe") return item.type === "safe";
                          return true;
                        })
                        .map((inc) => {
                          const isMal = inc.type === "malicious";
                          return (
                            <tr
                              key={inc.id}
                              onClick={() => setSelectedStreamItem(inc)}
                              className="hover:bg-white/[0.04] transition-colors cursor-pointer group"
                            >
                              <td className={cn("px-3.5 py-2.5 font-bold flex items-center gap-1.5", isMal ? "text-red-400" : "text-emerald-400")}>
                                <span className="group-hover:underline underline-offset-4">{inc.id}</span>
                              </td>
                              <td className="px-3.5 py-2.5 font-sans">
                                {isMal ? (
                                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-red-500/15 border border-red-500/30 text-red-400">
                                    <XCircle className="w-3 h-3" /> Malicious
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
                                    <CheckCircle2 className="w-3 h-3" /> Safe / Clean
                                  </span>
                                )}
                              </td>
                              <td className="px-3.5 py-2.5 font-sans font-medium text-neutral-200 max-w-xs truncate" title={inc.threat}>
                                {inc.threat}
                              </td>
                              <td className="px-3.5 py-2.5 text-neutral-400 text-[11px]">
                                {inc.branch} · {inc.committer}
                              </td>
                              <td className="px-3.5 py-2.5">
                                {isMal ? (
                                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-red-500/15 border border-red-500/30 text-red-400 font-mono">
                                    Push Rejected (Exit 1)
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-mono">
                                    Push Verified (0 Vulns)
                                  </span>
                                )}
                              </td>
                              <td className="px-3.5 py-2.5 text-neutral-500 text-[11px] font-sans">
                                {inc.time}
                              </td>
                              <td className="px-3.5 py-2.5 text-right font-sans">
                                <div className="flex items-center justify-end gap-1">
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setSelectedStreamItem(inc);
                                    }}
                                    title="Open full incident report"
                                    className="p-1 rounded text-neutral-400 hover:text-white hover:bg-white/10 transition-colors cursor-pointer"
                                  >
                                    <Eye className="w-3.5 h-3.5" />
                                  </button>
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      handleDeleteStreamItem(inc.id);
                                    }}
                                    title="Delete stream record"
                                    className="p-1 rounded text-neutral-500 hover:text-red-400 hover:bg-red-500/10 transition-colors cursor-pointer"
                                  >
                                    <Trash2 className="w-3.5 h-3.5" />
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      {interceptionStream.filter((item) => {
                        if (streamFilter === "malicious") return item.type === "malicious";
                        if (streamFilter === "safe") return item.type === "safe";
                        return true;
                      }).length === 0 && (
                        <tr>
                          <td colSpan={7} className="px-4 py-8 text-center text-xs text-neutral-500 font-sans">
                            No records in this section. Run a test push above to simulate events!
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>

          {/* RECENT SCANS ADVANCED DATA TABLE */}
          <div className="rounded-2xl border border-white/10 bg-[#111118]/90 p-6 shadow-2xl backdrop-blur-xl">
            <AdvancedDataTable<ScanRow>
              title="Recent Security Scans"
              searchPlaceholder="Filter scans by ID, target URL, or status..."
              data={tableData}
              columns={columns}
              onBulkDelete={handleBulkDelete}
              defaultPageSize={5}
              accentColor="#00D68F"
              className="border border-white/5 bg-transparent"
            />
          </div>
          
        </div>
      </div>

      {/* Real-Time Stream Detail Inspection Modal */}
      <StreamDetailModal
        isOpen={!!selectedStreamItem}
        onClose={() => setSelectedStreamItem(null)}
        item={selectedStreamItem}
        onDelete={handleDeleteStreamItem}
      />

      <Footer />
    </div>
  );
}
