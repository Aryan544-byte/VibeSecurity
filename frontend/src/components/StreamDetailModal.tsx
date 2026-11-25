import { useState } from "react";
import { createPortal } from "react-dom";
import { motion, AnimatePresence } from "framer-motion";
import {
  X,
  ShieldAlert,
  ShieldCheck,
  Copy,
  Check,
  ExternalLink,
  Trash2,
  User,
  GitBranch,
  Github,
  Terminal,
  Code2,
  Clock,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  FileCode,
  Lock,
} from "lucide-react";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import { CWE_INFO } from "@/lib/codeSamples";

export interface StreamItemData {
  id: string;
  type: "malicious" | "safe";
  threat: string;
  repo: string;
  branch: string;
  committer: string;
  time: string;
  cwe?: string;
}

interface StreamDetailModalProps {
  isOpen: boolean;
  onClose: () => void;
  item: StreamItemData | null;
  onDelete?: (id: string) => void;
}

export function StreamDetailModal({ isOpen, onClose, item, onDelete }: StreamDetailModalProps) {
  const [copiedId, setCopiedId] = useState(false);
  const [copiedFix, setCopiedFix] = useState(false);
  const [copiedJson, setCopiedJson] = useState(false);

  if (!isOpen || !item) return null;

  const isMalicious = item.type === "malicious";
  const isDemo = item.id.startsWith("DEMO-");

  // Attempt to parse CWE from threat string or item field
  const cweMatch = item.cwe || item.threat.match(/CWE-\d+/i)?.[0]?.toUpperCase();
  const cweDetails = cweMatch ? CWE_INFO[cweMatch] : null;

  // Extract affected file if pattern like "in path/to/file.ext" is present
  const fileMatch = item.threat.match(/in\s+([a-zA-Z0-9_\-./\\]+\.[a-zA-Z0-9]+)/i)?.[1];

  const handleCopyId = () => {
    navigator.clipboard.writeText(item.id);
    setCopiedId(true);
    toast.success(`Copied Stream ID ${item.id}`);
    setTimeout(() => setCopiedId(false), 2000);
  };

  const handleCopyFix = (code: string) => {
    navigator.clipboard.writeText(code);
    setCopiedFix(true);
    toast.success("Copied recommended remediation fix code!");
    setTimeout(() => setCopiedFix(false), 2000);
  };

  const handleCopyJson = () => {
    const payload = JSON.stringify(item, null, 2);
    navigator.clipboard.writeText(payload);
    setCopiedJson(true);
    toast.success("Copied incident JSON payload to clipboard!");
    setTimeout(() => setCopiedJson(false), 2000);
  };

  const githubActionsUrl = item.repo
    ? `https://github.com/${item.repo.replace(/^https?:\/\/github\.com\//i, "")}/actions`
    : null;

  const githubRepoUrl = item.repo
    ? `https://github.com/${item.repo.replace(/^https?:\/\/github\.com\//i, "")}`
    : null;

  return createPortal(
    <AnimatePresence>
      <div className="fixed inset-0 z-[99999] flex items-center justify-center p-3 sm:p-5 overflow-y-auto">
        {/* Backdrop */}
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.2 }}
          onClick={onClose}
          className="fixed inset-0 bg-black/85 backdrop-blur-md"
        />

        {/* Modal Dialog Card */}
        <motion.div
          initial={{ opacity: 0, scale: 0.94, y: 20 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          exit={{ opacity: 0, scale: 0.94, y: 20 }}
          transition={{ duration: 0.25, ease: "easeOut" }}
          className={cn(
            "relative w-full max-w-3xl my-auto rounded-[24px] border bg-[#0B0F15]/98 text-white shadow-2xl overflow-hidden backdrop-blur-2xl z-10 flex flex-col max-h-[90vh]",
            isMalicious
              ? "border-red-500/40 shadow-[0_0_80px_rgba(239,68,68,0.25)]"
              : "border-emerald-500/40 shadow-[0_0_80px_rgba(16,185,129,0.2)]"
          )}
        >
          {/* Top Ambient Glow Strip */}
          <div
            className={cn(
              "h-1.5 w-full",
              isMalicious
                ? "bg-gradient-to-r from-red-600 via-amber-400 to-red-600 animate-pulse"
                : "bg-gradient-to-r from-emerald-500 via-teal-300 to-emerald-500"
            )}
          />

          {/* Modal Header */}
          <div className="p-5 sm:p-6 pb-4 border-b border-white/10 flex items-start justify-between gap-4 shrink-0">
            <div className="flex items-start gap-3.5">
              <div
                className={cn(
                  "p-2.5 rounded-2xl border shrink-0 mt-0.5",
                  isMalicious
                    ? "bg-red-500/15 border-red-500/40 text-red-400"
                    : "bg-emerald-500/15 border-emerald-500/40 text-emerald-400"
                )}
              >
                {isMalicious ? (
                  <ShieldAlert className="w-6 h-6 animate-pulse" />
                ) : (
                  <ShieldCheck className="w-6 h-6" />
                )}
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2 mb-1.5">
                  <span
                    className={cn(
                      "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wider uppercase border",
                      isMalicious
                        ? "bg-red-500/20 text-red-300 border-red-500/40 animate-pulse"
                        : "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                    )}
                  >
                    {isMalicious ? <XCircle className="w-3 h-3" /> : <CheckCircle2 className="w-3 h-3" />}
                    <span>{isMalicious ? "Malicious Intrusion Blocked" : "Safe Code Push Verified"}</span>
                  </span>

                  <button
                    type="button"
                    onClick={handleCopyId}
                    title="Click to copy Stream ID"
                    className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-neutral-900 border border-white/15 text-[11px] font-mono text-neutral-300 hover:text-white hover:border-white/30 transition-colors cursor-pointer"
                  >
                    <span>{item.id}</span>
                    {copiedId ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3 text-neutral-500" />}
                  </button>

                  <span className="text-xs text-neutral-500">· {item.time}</span>
                </div>

                <h3 className="text-lg font-bold text-white tracking-tight flex items-center gap-2">
                  <span>{isMalicious ? "Defense Shield Gate: Code Push Aborted" : "Continuous Gate: Build Approved"}</span>
                </h3>
              </div>
            </div>

            <button
              type="button"
              onClick={onClose}
              className="p-2 rounded-xl text-neutral-400 hover:text-white hover:bg-white/10 transition-colors cursor-pointer shrink-0"
              title="Close modal"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          {/* Modal Scrollable Body */}
          <div className="p-5 sm:p-6 overflow-y-auto space-y-5 text-xs font-sans">
            {/* 4 Metadata Cards Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
              {/* Card 1: Repository */}
              <div className="p-3.5 rounded-xl border border-white/10 bg-black/40">
                <p className="text-[10px] uppercase font-bold tracking-wider text-neutral-400 mb-1 flex items-center gap-1.5">
                  <Github className="w-3 h-3 text-indigo-400" />
                  Target Repository
                </p>
                {githubRepoUrl ? (
                  <a
                    href={githubRepoUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="text-xs font-bold font-mono text-white hover:text-primary transition-colors flex items-center gap-1 truncate"
                    title={item.repo}
                  >
                    <span className="truncate">{item.repo}</span>
                    <ExternalLink className="w-3 h-3 shrink-0 opacity-60" />
                  </a>
                ) : (
                  <p className="text-xs font-bold font-mono text-white truncate">{item.repo}</p>
                )}
                <p className="text-[10px] text-neutral-500 mt-1 flex items-center gap-1">
                  <GitBranch className="w-2.5 h-2.5 text-neutral-400" />
                  Branch: <span className="text-neutral-300 font-mono">{item.branch}</span>
                </p>
              </div>

              {/* Card 2: Threat Actor / Committer */}
              <div className="p-3.5 rounded-xl border border-white/10 bg-black/40">
                <p className="text-[10px] uppercase font-bold tracking-wider text-neutral-400 mb-1 flex items-center gap-1.5">
                  <User className="w-3 h-3 text-amber-400" />
                  Committer / Actor
                </p>
                <p className="text-xs font-bold font-mono text-white truncate flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-neutral-400" />
                  <span>{item.committer || "Unknown"}</span>
                </p>
              </div>

              {/* Card 3: Gate Action */}
              <div className="p-3.5 rounded-xl border border-white/10 bg-black/40">
                <p className="text-[10px] uppercase font-bold tracking-wider text-neutral-400 mb-1 flex items-center gap-1.5">
                  <Lock className="w-3 h-3 text-emerald-400" />
                  Gate Proper Action
                </p>
                <p
                  className={cn(
                    "text-xs font-bold font-mono truncate",
                    isMalicious ? "text-red-400" : "text-emerald-400"
                  )}
                >
                  {isMalicious ? "Push Rejected (Exit 1)" : "Push Verified (0 Vulns)"}
                </p>
                <p className="text-[10px] text-neutral-500 mt-1">
                  Policy: <span className="text-neutral-300">Strict (--fail-on high)</span>
                </p>
              </div>

              {/* Card 4: Timestamp */}
              <div className="p-3.5 rounded-xl border border-white/10 bg-black/40">
                <p className="text-[10px] uppercase font-bold tracking-wider text-neutral-400 mb-1 flex items-center gap-1.5">
                  <Clock className="w-3 h-3 text-cyan-400" />
                  Event Timestamp
                </p>
                <p className="text-xs font-bold font-mono text-white truncate">{item.time}</p>
                <p className="text-[10px] text-neutral-500 mt-1">
                  Source: <span className="text-neutral-300 font-mono">{isDemo ? "Demo button" : "CI alert"}</span>
                </p>
              </div>
            </div>

            {/* Incident Summary Card */}
            <div
              className={cn(
                "p-4.5 rounded-2xl border",
                isMalicious
                  ? "bg-red-500/[0.06] border-red-500/30 text-red-100"
                  : "bg-emerald-500/[0.06] border-emerald-500/30 text-emerald-100"
              )}
            >
              <div className="flex items-center gap-2 mb-2 font-bold text-sm">
                {isMalicious ? (
                  <AlertTriangle className="w-4 h-4 text-red-400" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                )}
                <span>{isMalicious ? "Reason of Threat & Violation Details" : "Verification Summary"}</span>
              </div>

              <div className="p-3 rounded-xl bg-black/60 border border-white/10 font-mono text-xs text-neutral-200 leading-relaxed break-words">
                {item.threat}
              </div>

              {fileMatch && (
                <div className="mt-2.5 flex items-center gap-2 text-xs text-neutral-300">
                  <FileCode className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Target Vulnerable File:</span>
                  <code className="px-2 py-0.5 rounded bg-black/60 border border-white/10 text-cyan-300 font-mono text-[11px]">
                    {fileMatch}
                  </code>
                </div>
              )}
            </div>

            {/* CWE Deep Dive & Security Impact (If Malicious) */}
            {isMalicious && cweDetails && (
              <div className="p-4.5 rounded-2xl border border-amber-500/30 bg-amber-500/[0.05]">
                <div className="flex items-center justify-between gap-2 mb-2">
                  <div className="flex items-center gap-2 text-sm font-bold text-amber-300">
                    <ShieldAlert className="w-4 h-4 text-amber-400" />
                    <span>CWE Security Classification: {cweMatch}</span>
                  </div>
                  {cweDetails.docsUrl && (
                    <a
                      href={cweDetails.docsUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="text-[11px] text-amber-400/80 hover:text-amber-300 inline-flex items-center gap-1 underline"
                    >
                      <span>MITRE CWE Details</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>

                <p className="text-xs font-semibold text-white mb-1">{cweDetails.name}</p>
                <p className="text-xs text-neutral-300 leading-relaxed">{cweDetails.impact}</p>

                {/* Remediation Fix Code Block */}
                <div className="mt-3.5">
                  <div className="flex items-center justify-between mb-1.5">
                    <span className="text-[10px] uppercase font-bold tracking-wider text-emerald-400 flex items-center gap-1">
                      <Code2 className="w-3.5 h-3.5" />
                      Example fix for this weakness type:
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopyFix(cweDetails.suggestedFix)}
                      className="text-[11px] text-neutral-400 hover:text-white inline-flex items-center gap-1 cursor-pointer transition-colors"
                    >
                      {copiedFix ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedFix ? "Copied" : "Copy Code"}</span>
                    </button>
                  </div>
                  <pre className="p-3.5 rounded-xl bg-black/90 border border-white/10 font-mono text-[11px] text-emerald-300 overflow-x-auto leading-relaxed whitespace-pre">
                    {cweDetails.suggestedFix}
                  </pre>
                </div>
              </div>
            )}

            {/* Gate Enforcement Audit Logs */}
            <div className="p-4 rounded-xl border border-white/10 bg-black/30">
              <p className="text-[10px] uppercase font-bold tracking-wider text-neutral-400 mb-2 flex items-center gap-1.5">
                <Terminal className="w-3 h-3 text-neutral-400" />
                Pipeline Gate Audit Trail
              </p>
              <div className="space-y-1.5 font-mono text-[11px]">
                <div className="flex items-center justify-between text-neutral-400 py-0.5 border-b border-white/5">
                  <span>Engine:</span>
                  <span className="text-neutral-200">VibeSecurity AI Code Validator v0.1</span>
                </div>
                <div className="flex items-center justify-between text-neutral-400 py-0.5 border-b border-white/5">
                  <span>Enforcement Gate:</span>
                  <span className="text-emerald-400">Strict (--fail-on high active)</span>
                </div>
                <div className="flex items-center justify-between text-neutral-400 py-0.5 border-b border-white/5">
                  <span>CI/CD Action:</span>
                  <span className={isMalicious ? "text-red-400 font-bold" : "text-emerald-400 font-bold"}>
                    {isMalicious ? "Exit Code 1 (PR Merge Blocked)" : "Exit Code 0 (Merge Approved)"}
                  </span>
                </div>
                <div className="flex items-center justify-between text-neutral-400 py-0.5">
                  <span>Record type:</span>
                  <span className="text-cyan-400">{isDemo ? "Demo only, nothing was scanned" : "Reported by CI"}</span>
                </div>
              </div>
            </div>
          </div>

          {/* Modal Footer Controls */}
          <div className="p-4 sm:p-5 border-t border-white/10 bg-black/60 flex flex-wrap items-center justify-between gap-3 shrink-0">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCopyJson}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-white/15 bg-white/5 hover:bg-white/10 text-neutral-300 text-xs font-semibold transition-colors cursor-pointer"
              >
                {copiedJson ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-neutral-400" />}
                <span>{copiedJson ? "Copied JSON" : "Copy Payload"}</span>
              </button>

              {githubActionsUrl && (
                <a
                  href={githubActionsUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-indigo-500/30 bg-indigo-500/10 hover:bg-indigo-500/20 text-indigo-300 text-xs font-semibold transition-colors"
                >
                  <Github className="w-3.5 h-3.5" />
                  <span>View GitHub Action Runs</span>
                  <ExternalLink className="w-3 h-3 opacity-60" />
                </a>
              )}
            </div>

            <div className="flex items-center gap-2 ml-auto">
              {onDelete && (
                <button
                  type="button"
                  onClick={() => {
                    onDelete(item.id);
                    onClose();
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-red-500/30 bg-red-500/10 hover:bg-red-500/20 text-red-400 text-xs font-semibold transition-colors cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Delete Record</span>
                </button>
              )}

              <button
                type="button"
                onClick={onClose}
                className="px-4 py-1.5 rounded-xl bg-white/10 hover:bg-white/20 text-white text-xs font-semibold transition-colors cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </motion.div>
      </div>
    </AnimatePresence>,
    document.body
  );
}
