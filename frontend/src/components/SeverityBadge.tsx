import { cn } from "@/lib/utils";
import type { Severity } from "@/lib/types";
import { AlertOctagon, AlertTriangle, Info, ShieldAlert, ShieldCheck } from "lucide-react";

interface SeverityBadgeProps {
  severity: Severity;
  className?: string;
  pulse?: boolean;
}

const config: Record<Severity, { label: string; color: string; bg: string; border: string; Icon: typeof Info }> = {
  critical: {
    label: "Critical",
    color: "text-severity-critical",
    bg: "bg-severity-critical/10",
    border: "border-severity-critical/40",
    Icon: AlertOctagon,
  },
  high: {
    label: "High",
    color: "text-severity-high",
    bg: "bg-severity-high/10",
    border: "border-severity-high/40",
    Icon: ShieldAlert,
  },
  medium: {
    label: "Medium",
    color: "text-severity-medium",
    bg: "bg-severity-medium/10",
    border: "border-severity-medium/40",
    Icon: AlertTriangle,
  },
  low: {
    label: "Low",
    color: "text-severity-low",
    bg: "bg-severity-low/10",
    border: "border-severity-low/40",
    Icon: Info,
  },
  info: {
    label: "Info",
    color: "text-severity-info",
    bg: "bg-severity-info/10",
    border: "border-severity-info/40",
    Icon: ShieldCheck,
  },
};

export function SeverityBadge({ severity, className, pulse }: SeverityBadgeProps) {
  const c = config[severity];
  const Icon = c.Icon;
  return (
    <span
      className={cn(
        "relative inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold uppercase tracking-wide",
        c.bg,
        c.color,
        c.border,
        pulse && severity === "critical" && "animate-glow-pulse",
        className,
      )}
    >
      <Icon className="h-3.5 w-3.5" aria-hidden />
      {c.label}
    </span>
  );
}
