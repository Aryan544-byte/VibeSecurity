import { RepairRequest } from "./ReleaseReview";
import { useState } from "react";
import { Link } from "react-router-dom";
import { ChevronDown, Sparkles, AlertTriangle, Lock } from "lucide-react";
import type { Finding } from "@/lib/types";
import { SeverityBadge } from "./SeverityBadge";
import { CodeBlock } from "./CodeBlock";
import { cn } from "@/lib/utils";

interface FindingCardProps {
  finding: Finding;
  isPro?: boolean;
  index?: number;
}

const borderBySeverity: Record<Finding["severity"], string> = {
  critical: "border-l-severity-critical",
  high: "border-l-severity-high",
  medium: "border-l-severity-medium",
  low: "border-l-severity-low",
  info: "border-l-severity-info",
};

const VERIFICATION = {
  proven: { style: "border-red-500/50 bg-red-500/15 text-red-300", meaning: "The scanner demonstrated this" },
  observed: { style: "border-amber-500/40 bg-amber-500/10 text-amber-300", meaning: "Seen directly, not shown to be exploitable" },
  suspected: { style: "border-border bg-background-secondary/60 text-muted-foreground", meaning: "Not verified: check before acting" },
};

export function FindingCard({ finding, isPro = false, index = 0 }: FindingCardProps) {
  const [open, setOpen] = useState(false);
  const [showFix, setShowFix] = useState(false);

  return (
    <article
      className={cn(
        "group rounded-xl border border-l-4 border-border bg-card/70 backdrop-blur-sm transition-all duration-200 hover:border-primary/40 animate-fade-in-up",
        borderBySeverity[finding.severity],
      )}
      style={{ animationDelay: `${index * 50}ms` }}
    >
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-3 px-4 py-3 text-left"
      >
        <SeverityBadge severity={finding.severity} pulse={finding.severity === "critical"} />
        <span className="hidden rounded-full border border-border bg-background-secondary/60 px-2.5 py-1 text-[10px] font-medium uppercase tracking-wider text-muted-foreground sm:inline-block">
          {finding.category}
        </span>
        <span
          title={VERIFICATION[finding.verification ?? "suspected"].meaning}
          className={cn(
            "shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider",
            VERIFICATION[finding.verification ?? "suspected"].style,
          )}
        >
          {finding.verification ?? "suspected"}
        </span>
        <h3 className="flex-1 truncate font-semibold text-foreground">{finding.title}</h3>
        {finding.fix_available && finding.ai_reasoning && (
          <span className="hidden items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-primary-glow md:inline-flex">
            <Sparkles className="h-3 w-3" /> AI Enhanced
          </span>
        )}
        <ChevronDown
          className={cn("h-4 w-4 text-muted-foreground transition-transform", open && "rotate-180")}
        />
      </button>

      {open && (
        <div className="space-y-4 border-t border-border px-4 py-4 animate-fade-in">
          <div className="grid gap-4 md:grid-cols-2">
            <section className="rounded-lg border border-border bg-background-secondary/60 p-3">
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Technical Detail
              </h4>
              <pre className="scrollbar-thin overflow-auto whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-foreground/90">
                {finding.technical_detail}
                {finding.evidence ? `\n\n${finding.evidence}` : ""}
              </pre>
            </section>
            <section className="rounded-lg border border-severity-high/30 bg-severity-high/5 p-3">
              <h4 className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-severity-high">
                <AlertTriangle className="h-3.5 w-3.5" /> Business Impact
              </h4>
              <p className="text-sm leading-relaxed text-foreground/90">{finding.business_impact}</p>
            </section>
          </div>

          <RepairRequest finding={finding} />
          {finding.fix_available && finding.fix_code && (
            <div>
              {!showFix ? (
                <button
                  onClick={() => setShowFix(true)}
                  className="inline-flex items-center gap-2 rounded-full border border-primary/40 bg-primary/10 px-5 py-2 text-sm font-semibold text-primary-glow transition-all hover:bg-primary/20 hover:shadow-glow-sm cursor-pointer"
                >
                  <Sparkles className="h-4 w-4" /> View suggested fix
                </button>
              ) : (
                <div className="relative">
                  {finding.fix_steps && finding.fix_steps.length > 0 && (
                    <div className={cn("mb-4 space-y-2", !isPro && "blur-[4px] select-none pointer-events-none")}>
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Implementation Steps</h4>
                      <ol className="list-decimal list-inside space-y-1 text-sm text-foreground/90">
                        {finding.fix_steps.map((step, i) => (
                          <li key={i} className="pl-1 leading-relaxed text-muted-foreground"><span className="text-foreground">{step}</span></li>
                        ))}
                      </ol>
                    </div>
                  )}
                  <CodeBlock code={finding.fix_code} language="fix" blurred={!isPro} />
                  {!isPro && (
                    <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 rounded-xl bg-background/70 backdrop-blur-[2px]">
                      <Lock className="h-5 w-5 text-primary-glow" />
                      <p className="text-sm font-semibold text-foreground">Upgrade to Pro to unlock AI fixes</p>
                      <Link
                        to="/login?plan=pro&period=monthly"
                        className="rounded-full bg-gradient-primary px-5 py-1.5 text-xs font-semibold text-primary-foreground shadow-glow-sm transition-transform hover:scale-105"
                      >
                        Upgrade
                      </Link>
                    </div>
                  )}
                </div>
              )}
              {finding.ai_reasoning && showFix && (
                <p className="mt-2 text-xs italic text-muted-foreground">💡 {finding.ai_reasoning}</p>
              )}
            </div>
          )}
        </div>
      )}
    </article>
  );
}
