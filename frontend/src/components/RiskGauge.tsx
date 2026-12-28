import { useEffect, useRef, useState } from "react";
import type { RiskLevel } from "@/lib/types";
import { cn } from "@/lib/utils";

interface RiskGaugeProps {
  score: number; // 0-100
  level: RiskLevel;
  className?: string;
  compact?: boolean;
}

const levelMeta: Record<RiskLevel, { label: string; color: string }> = {
  clean: { label: "NO FINDINGS", color: "hsl(var(--severity-safe))" },
  low: { label: "LOW", color: "hsl(var(--severity-low))" },
  medium: { label: "MEDIUM", color: "hsl(var(--severity-medium))" },
  high: { label: "HIGH", color: "hsl(var(--severity-high))" },
  critical: { label: "CRITICAL", color: "hsl(var(--severity-critical))" },
};

export function RiskGauge({ score, level, className, compact = false }: RiskGaugeProps) {
  const [displayed, setDisplayed] = useState(0);
  const start = useRef<number | null>(null);

  useEffect(() => {
    let raf = 0;
    const duration = 1200;
    const animate = (t: number) => {
      if (start.current === null) start.current = t;
      const p = Math.min(1, (t - start.current) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      setDisplayed(Math.round(eased * score));
      if (p < 1) raf = requestAnimationFrame(animate);
    };
    raf = requestAnimationFrame(animate);
    return () => cancelAnimationFrame(raf);
  }, [score]);

  const meta = levelMeta[level];
  // Semi-circle gauge
  const size = compact ? 120 : 220;
  const stroke = compact ? 10 : 16;
  const r = (size - stroke) / 2;
  const cx = size / 2;
  const cy = size / 2;
  const circumference = Math.PI * r; // half circle
  const progress = (displayed / 100) * circumference;

  return (
    <div className={cn("flex flex-col items-center", className)}>
      <div className="relative" style={{ width: size, height: size / 2 + 12 }}>
        <svg width={size} height={size / 2 + 12} viewBox={`0 0 ${size} ${size / 2 + 12}`}>
          <defs>
            <linearGradient id="gauge-grad" x1="0" x2="1">
              <stop offset="0%" stopColor="hsl(var(--severity-safe))" />
              <stop offset="35%" stopColor="hsl(var(--severity-medium))" />
              <stop offset="70%" stopColor="hsl(var(--severity-high))" />
              <stop offset="100%" stopColor="hsl(var(--severity-critical))" />
            </linearGradient>
          </defs>
          {/* Track */}
          <path
            d={`M ${stroke / 2} ${cy} A ${r} ${r} 0 0 1 ${size - stroke / 2} ${cy}`}
            stroke="hsl(var(--border))"
            strokeWidth={stroke}
            fill="none"
            strokeLinecap="round"
          />
          {/* Progress */}
          <path
            d={`M ${stroke / 2} ${cy} A ${r} ${r} 0 0 1 ${size - stroke / 2} ${cy}`}
            stroke="url(#gauge-grad)"
            strokeWidth={stroke}
            fill="none"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={circumference - progress}
            style={{ transition: "stroke-dashoffset 80ms linear" }}
          />
        </svg>
        <div className="absolute inset-x-0 bottom-0 flex flex-col items-center">
          <span className={compact ? "font-mono text-2xl font-bold tabular-nums text-foreground" : "font-mono text-5xl font-bold tabular-nums text-foreground"}>{displayed}</span>
          {!compact && <span className="text-xs text-muted-foreground">/ 100 risk</span>}
        </div>
      </div>
      {!compact && (
        <div
          className="mt-3 rounded-full border px-4 py-1 text-xs font-bold uppercase tracking-widest"
          style={{ color: meta.color, borderColor: `${meta.color}55`, background: `${meta.color}10` }}
        >
          {meta.label}
        </div>
      )}
    </div>
  );
}
