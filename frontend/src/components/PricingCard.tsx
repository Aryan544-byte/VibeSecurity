import { Check, Sparkles } from "lucide-react";
import { cn } from "@/lib/utils";
import { useNavigate } from "react-router-dom";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";
import type { BillingCycle } from "@/lib/types";

export interface PricingTier {
  id: "free" | "pro" | "enterprise";
  name: string;
  monthlyPrice: number | null;
  yearlyPrice: number | null;
  threeDayPrice?: number;
  description: string;
  features: string[];
  lockedFeatures?: string[];
  cta: string;
  popular?: boolean;
}

interface PricingCardProps {
  tier: PricingTier;
  index?: number;
  billingCycle: BillingCycle;
}

export function PricingCard({ tier, index = 0, billingCycle }: PricingCardProps) {
  const navigate = useNavigate();

  const price =
    tier.monthlyPrice === null
      ? null
      : billingCycle === "yearly"
      ? tier.yearlyPrice
      : tier.monthlyPrice;

  const handleCta = () => {
    if (tier.id === "free") {
      navigate("/audit");
    } else {
      navigate(`/login?plan=${tier.id}&period=${billingCycle}`);
    }
  };

  return (
    <div
      className={cn(
        "relative flex flex-col rounded-2xl border border-border bg-gradient-card p-6 backdrop-blur-md transition-all duration-300 hover-lift animate-fade-in-up",
        tier.popular && "border-primary/60 shadow-glow"
      )}
      style={{ animationDelay: `${index * 100}ms` }}
    >
      {tier.popular && (
        <span className="absolute -top-3 left-1/2 -translate-x-1/2 rounded-full bg-gradient-primary px-3 py-1 text-[10px] font-bold uppercase tracking-widest text-primary-foreground shadow-glow-sm">
          Most Popular
        </span>
      )}

      <h3 className="text-lg font-bold text-foreground">{tier.name}</h3>
      <p className="mt-1 text-sm text-muted-foreground">{tier.description}</p>

      {/* Price */}
      <div className="mt-4 flex items-baseline gap-1">
        {price === null ? (
          <span className="text-4xl font-bold text-gradient">$0</span>
        ) : (
          <>
            <span className="text-4xl font-bold text-gradient">${price}</span>
            <span className="text-sm text-muted-foreground">
              {billingCycle === "yearly" ? "/yr" : "/mo"}
            </span>
          </>
        )}
      </div>
      {billingCycle === "yearly" && tier.monthlyPrice !== null && tier.yearlyPrice !== null && (
        <p className="mt-0.5 text-[11px] text-severity-safe font-medium">
          Save ${tier.monthlyPrice * 12 - tier.yearlyPrice} vs monthly
        </p>
      )}

      {/* Features */}
      <ul className="mt-5 flex-1 space-y-2.5">
        {tier.features.map((f) => (
          <li key={f} className="flex items-start gap-2 text-sm text-foreground/90">
            <Check className="mt-0.5 h-4 w-4 shrink-0 text-severity-safe" />
            <span>{f}</span>
          </li>
        ))}
        {tier.lockedFeatures?.map((f) => (
          <li key={f} className="flex items-start gap-2 text-sm text-muted-foreground/50 line-through">
            <Check className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground/40" />
            <span>{f}</span>
          </li>
        ))}
      </ul>

      {/* CTA */}
      {tier.popular || tier.id === "enterprise" ? (
        <NeonEdgeButton
          id={`pricing-cta-${tier.id}`}
          onClick={handleCta}
          neonColor={tier.id === "enterprise" ? "amber" : "emerald"}
          fullWidth
          className="mt-6"
          icon={tier.id !== "free" ? <Sparkles className="h-3.5 w-3.5" /> : undefined}
        >
          {tier.cta}
        </NeonEdgeButton>
      ) : (
        <button
          id={`pricing-cta-${tier.id}`}
          onClick={handleCta}
          className="mt-6 inline-flex w-full items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-semibold transition-all border border-border bg-secondary text-foreground hover:border-primary/60 cursor-pointer"
        >
          {tier.cta}
        </button>
      )}

      {tier.threeDayPrice !== undefined && (
        <button
          onClick={() => navigate(`/login?plan=${tier.id}&period=3day`)}
          className="mt-3 w-full rounded-lg border border-primary/20 bg-background/50 px-4 py-2 text-xs font-semibold text-muted-foreground transition-all hover:bg-primary/10 hover:text-primary-glow"
        >
          Or try 3 days for ${tier.threeDayPrice}
        </button>
      )}
    </div>
  );
}
