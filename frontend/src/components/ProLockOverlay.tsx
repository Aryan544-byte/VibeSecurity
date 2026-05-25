import { Link } from "react-router-dom";
import { Lock, Sparkles } from "lucide-react";
import { cn } from "@/lib/utils";

interface ProLockOverlayProps {
  className?: string;
  featureName?: string;
  plan?: "pro" | "enterprise";
  redirectPlan?: "pro" | "enterprise";
}

/**
 * Renders an absolute-positioned blurred lock overlay over any Pro-gated section.
 * The parent element MUST have `position: relative` and `overflow: hidden`.
 */
export function ProLockOverlay({
  className,
  featureName = "This feature",
  plan = "pro",
  redirectPlan = "pro",
}: ProLockOverlayProps) {
  const planLabel = plan === "enterprise" ? "Enterprise" : "Pro";

  return (
    <div
      className={cn(
        "absolute inset-0 z-20 flex flex-col items-center justify-center gap-4 rounded-xl",
        "bg-background/70 backdrop-blur-md text-center px-6",
        className
      )}
    >
      {/* Lock icon */}
      <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-primary shadow-glow animate-float">
        <Lock className="h-5 w-5 text-primary-foreground" />
      </div>

      <div>
        <p className="text-xs font-semibold uppercase tracking-widest text-primary-glow">
          <Sparkles className="mr-1 inline h-3 w-3" />
          {planLabel} Feature
        </p>
        <h3 className="mt-1 text-base font-bold text-foreground">
          {featureName} requires {planLabel}
        </h3>
        <p className="mt-1 text-xs text-muted-foreground max-w-xs">
          Upgrade to unlock this and all other premium features.
        </p>
      </div>

      <Link
        to={`/login?plan=${redirectPlan}&period=monthly`}
        className="rounded-md bg-gradient-primary px-5 py-2.5 text-sm font-bold text-primary-foreground shadow-glow transition-transform hover:scale-105"
      >
        Upgrade to {planLabel}
      </Link>
    </div>
  );
}
