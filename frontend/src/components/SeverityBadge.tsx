import { cn } from "@/lib/utils";
import type { Severity } from "@/lib/types";
import { AlertOctagon, AlertTriangle, Info, ShieldAlert, ShieldCheck } from "lucide-react";
import { Badge, type BadgeTone } from "@/components/ui/badge";

interface SeverityBadgeProps {
  severity: Severity;
  className?: string;
  pulse?: boolean;
}

const config: Record<
  Severity,
  { label: string; tone: BadgeTone; Icon: typeof Info; customClass?: string }
> = {
  critical: {
    label: "Critical",
    tone: "danger",
    Icon: AlertOctagon,
    customClass: "border-red-500/40 bg-red-500/15 text-red-400 shadow-sm shadow-red-950/30",
  },
  high: {
    label: "High",
    tone: "danger",
    Icon: ShieldAlert,
    customClass: "border-orange-500/40 bg-orange-500/15 text-orange-400",
  },
  medium: {
    label: "Medium",
    tone: "warning",
    Icon: AlertTriangle,
    customClass: "border-amber-500/40 bg-amber-500/15 text-amber-400",
  },
  low: {
    label: "Low",
    tone: "neutral",
    Icon: Info,
    customClass: "border-sky-500/40 bg-sky-500/15 text-sky-400",
  },
  info: {
    label: "Info",
    tone: "success",
    Icon: ShieldCheck,
    customClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-400",
  },
};

export function SeverityBadge({ severity, className, pulse }: SeverityBadgeProps) {
  const c = config[severity] || config.info;
  const Icon = c.Icon;
  return (
    <Badge
      variant="soft"
      tone={c.tone}
      dot
      pulse={pulse || severity === "critical"}
      className={cn("uppercase tracking-wider font-bold text-[11px] gap-1.5 h-6", c.customClass, className)}
    >
      <Icon className="h-3 w-3" aria-hidden />
      <span>{c.label}</span>
    </Badge>
  );
}
