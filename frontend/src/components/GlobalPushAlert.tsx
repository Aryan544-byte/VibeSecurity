import React, { useState, useEffect } from "react";
import { Link, useLocation } from "react-router-dom";
import { AnimatePresence, motion } from "framer-motion";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { supabase } from "@/lib/supabase";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import { ShieldAlert, ArrowRight } from "lucide-react";

interface InterceptionItem {
  id: string;
  type: "safe" | "malicious";
  threat: string;
  repo: string;
  branch: string;
  committer: string;
  time: string;
  cwe?: string;
}

interface PushNotificationState {
  id: string;
  tone: "success" | "danger";
  committer: string;
  repo: string;
  branch: string;
  title: string;
  description: string;
  threat?: string;
}

function playCyberAlertSound() {
  try {
    const AudioContextClass = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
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
    // ignore audio context restrictions
  }
}

export function GlobalPushAlert() {
  const [pushNotification, setPushNotification] = useState<PushNotificationState | null>(null);
  const location = useLocation();

  useEffect(() => {
    let dismissTimer: NodeJS.Timeout | null = null;

    const channel = supabase
      .channel("vibeguard_global_interceptions", {
        config: { broadcast: { self: false } },
      })
      .on("broadcast", { event: "live_incident" }, (eventPayload) => {
        const item = eventPayload.payload as InterceptionItem;
        if (!item || !item.id) return;

        // Persist to localStorage stream so Dashboard immediately reflects it
        try {
          const raw = localStorage.getItem("vibeguard_interception_stream");
          const stream: InterceptionItem[] = raw ? JSON.parse(raw) : [];
          if (!stream.some((p) => p.id === item.id)) {
            const next = [item, ...stream];
            localStorage.setItem("vibeguard_interception_stream", JSON.stringify(next));
            window.dispatchEvent(new CustomEvent("vibeguard_stream_updated", { detail: next }));
          }
        } catch {
          // ignore
        }

        // If the user is currently on /dashboard, Dashboard.tsx handles the alert locally
        if (window.location.pathname.startsWith("/dashboard")) {
          return;
        }

        // Handle Alert UI & Sound on all other pages
        if (item.type === "malicious") {
          playCyberAlertSound();
          toast.error(`🚨 [REALTIME ALERT] Intrusion intercepted on ${item.repo}!`, {
            duration: 8000,
            description: item.threat,
          });

          setPushNotification({
            id: item.id,
            tone: "danger",
            committer: item.committer,
            repo: item.repo,
            branch: item.branch,
            title: "🚨 Remote Push Aborted — Intrusion Intercepted in Realtime!",
            threat: item.threat,
            description: `[Cross-Device Realtime] Malicious push attempted on ${item.repo} by ${item.committer}. VibeGuard Shield rejected it!`,
          });
        } else {
          toast.success(`✅ [REALTIME SYNC] Clean push verified on ${item.repo}!`, {
            description: `${item.committer} pushed to ${item.branch}. Passed 30+ AST heuristics.`,
          });

          setPushNotification({
            id: item.id,
            tone: "success",
            committer: item.committer,
            repo: item.repo,
            branch: item.branch,
            title: "✅ Clean Push Verified in Realtime",
            description: `[Cross-Device Realtime] ${item.committer} pushed to ${item.repo} (${item.branch}). Passed 30+ AST heuristics.`,
          });
        }

        if (dismissTimer) clearTimeout(dismissTimer);
        dismissTimer = setTimeout(() => {
          setPushNotification(null);
        }, 10000);
      })
      .subscribe();

    return () => {
      if (dismissTimer) clearTimeout(dismissTimer);
      supabase.removeChannel(channel);
    };
  }, []);

  // Do not render floating alert if currently on Dashboard (Dashboard has its own embedded alert)
  if (location.pathname.startsWith("/dashboard")) {
    return null;
  }

  return (
    <div className="fixed top-20 md:top-24 left-1/2 -translate-x-1/2 z-[9999] w-[94vw] max-w-xl pointer-events-none">
      <AnimatePresence mode="wait">
        {pushNotification && (
          <motion.div
            key={pushNotification.id}
            initial={{ opacity: 0, y: -30, scale: 0.95 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -20, scale: 0.95 }}
            transition={{ duration: 0.28, ease: "easeOut" }}
            className="pointer-events-auto shadow-[0_20px_60px_rgba(0,0,0,0.85)] rounded-[24px] relative overflow-hidden backdrop-blur-2xl"
          >
            <Alert
              key={pushNotification.id}
              tone={pushNotification.tone}
              dismissible
              onDismiss={() => setPushNotification(null)}
              className={cn(
                "border-2 transition-all p-4.5 sm:p-5 pb-6",
                pushNotification.tone === "success"
                  ? "bg-[#061811]/98 border-emerald-500/60 shadow-[0_10px_40px_rgba(16,185,129,0.35)] text-emerald-100"
                  : "bg-[#1E080C]/98 border-red-500/70 shadow-[0_10px_45px_rgba(239,68,68,0.45)] text-red-100"
              )}
            >
              <div className="min-w-0 pr-2">
                <div className="flex items-center gap-2 mb-1.5 flex-wrap">
                  <span
                    className={cn(
                      "text-[10px] font-bold tracking-wider uppercase px-2.5 py-0.5 rounded-full border",
                      pushNotification.tone === "success"
                        ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                        : "bg-red-500/25 text-red-300 border-red-500/50 animate-pulse"
                    )}
                  >
                    {pushNotification.tone === "success" ? "GitHub Push Safe" : "Push Aborted & Blocked"}
                  </span>
                  <span className="text-[11px] font-mono text-neutral-400">
                    {pushNotification.repo} ({pushNotification.branch})
                  </span>
                  <span className="text-[10px] text-neutral-500 ml-auto">
                    Auto-closes in 10s
                  </span>
                </div>

                <AlertTitle
                  className={cn(
                    "text-sm font-bold flex items-center gap-2",
                    pushNotification.tone === "success" ? "text-emerald-300" : "text-red-300"
                  )}
                >
                  {pushNotification.tone === "danger" && <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 animate-pulse" />}
                  <span>{pushNotification.title}</span>
                </AlertTitle>

                <AlertDescription
                  className={cn(
                    "text-xs mt-1 leading-relaxed",
                    pushNotification.tone === "success" ? "text-emerald-200/90" : "text-red-200/90"
                  )}
                >
                  <span className="font-semibold underline decoration-white/20">{pushNotification.committer}</span>{" "}
                  {pushNotification.description}
                  {pushNotification.threat && (
                    <span className="block mt-2 font-mono font-medium text-[11px] p-2 rounded-xl bg-black/60 border border-red-500/40 text-amber-300">
                      ⚠️ Threat: {pushNotification.threat}
                    </span>
                  )}
                </AlertDescription>

                <div className="mt-3 flex items-center gap-2">
                  <Link
                    to="/dashboard"
                    className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-semibold rounded-lg bg-white/10 hover:bg-white/20 text-white transition-colors border border-white/15"
                  >
                    <span>View Shield Incident in Dashboard</span>
                    <ArrowRight className="w-3 h-3" />
                  </Link>
                </div>
              </div>
            </Alert>

            {/* Visual 10-Second Countdown Progress Bar */}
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
  );
}
