import { Check, Loader2 } from "lucide-react";
import { cn } from "@/lib/utils";

export interface ScanStep {
  label: string;
  status: "pending" | "running" | "done";
}

interface ScanProgressProps {
  steps: ScanStep[];
  percent: number;
  etaSeconds?: number;
}

export function ScanProgress({ steps, percent, etaSeconds }: ScanProgressProps) {
  const size = 220;
  const stroke = 14;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const offset = c - (percent / 100) * c;

  return (
    <div className="flex w-full max-w-xl flex-col items-center gap-8 animate-fade-in">
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <defs>
            <linearGradient id="scan-grad" x1="0" x2="1" y1="0" y2="1">
              <stop offset="0%" stopColor="hsl(var(--primary))" />
              <stop offset="100%" stopColor="hsl(var(--primary-glow))" />
            </linearGradient>
          </defs>
          <circle cx={size / 2} cy={size / 2} r={r} stroke="hsl(var(--border))" strokeWidth={stroke} fill="none" />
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
          <span className="font-mono text-5xl font-bold tabular-nums text-foreground">{Math.round(percent)}%</span>
          <span className="mt-1 text-xs uppercase tracking-widest text-muted-foreground">Scanning</span>
        </div>
        <div className="pointer-events-none absolute inset-0 rounded-full bg-primary/10 blur-2xl" />
      </div>

      <div className="w-full rounded-xl border border-border bg-background-secondary/80 p-4">
        <ul className="space-y-2 font-mono text-sm">
          {steps.map((s, i) => (
            <li
              key={s.label}
              className={cn(
                "flex items-center gap-3 animate-slide-in-left",
                s.status === "pending" && "text-muted-foreground/60",
                s.status === "running" && "text-foreground",
                s.status === "done" && "text-severity-safe",
              )}
              style={{ animationDelay: `${i * 80}ms` }}
            >
              <span className="flex h-5 w-5 items-center justify-center">
                {s.status === "done" && <Check className="h-4 w-4" />}
                {s.status === "running" && <Loader2 className="h-4 w-4 animate-spin text-primary" />}
                {s.status === "pending" && <span className="h-1.5 w-1.5 rounded-full bg-muted-foreground/40" />}
              </span>
              <span className="flex-1 truncate">{s.label}</span>
            </li>
          ))}
        </ul>
      </div>

      {etaSeconds !== undefined && (
        <p className="text-xs text-muted-foreground">~{etaSeconds}s remaining</p>
      )}
    </div>
  );
}
