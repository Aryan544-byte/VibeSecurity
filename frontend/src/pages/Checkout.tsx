import { checkoutFromQuery, checkoutDestination } from "@/lib/checkout";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  Shield,
  Check,
  ArrowLeft,
  Sparkles,
  CreditCard,
  Lock,
} from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { cn } from "@/lib/utils";
import { toast } from "sonner";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";

import { API_BASE, getAuthHeader } from "@/lib/api";

const PLANS = {
  pro: {
    name: "Pro",
    monthly: 9,
    oneWeek: 5,
    features: [
      "Everything in Free",
      "AI-generated fix code",
      "Unlimited scans",
      "Schema & Env Var scanning",
      "Code Paste scanning",
      "Dashboard with 10 saved scans",
    ],
  },
  enterprise: {
    name: "Enterprise",
    monthly: 19,
    oneWeek: 9,
    features: [
      "Everything in Pro",
      "Unlimited saved scans",
      "Unlimited projects",
      "Priority support",
    ],
  },
};

export default function Checkout() {
  const { user, profile, isPro, loading } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();

  const selection = useMemo(() => checkoutFromQuery(params), [params]);
  const planKey = selection?.plan ?? "pro";
  const period = selection?.period ?? "monthly";
  const plan = PLANS[planKey];
  const price = period === "1week" ? plan.oneWeek : plan.monthly;
  const periodLabel = period === "1week" ? "for 1 week" : "/ month";

  const [stripeLoading, setStripeLoading] = useState(false);

  // Redirect unauthenticated users to login
  useEffect(() => {
    if (!selection) {
      navigate("/pricing", { replace: true });
    } else if (!loading && !user) {
      navigate(`/login?plan=${planKey}&period=${period}`);
    }
  }, [user, navigate, planKey, period, loading, selection]);

  // If already Pro/Enterprise redirect to dashboard
  useEffect(() => {
    if (isPro) {
      toast.success(`You already have ${profile?.plan} access!`);
      navigate("/dashboard");
    }
  }, [isPro, profile, navigate]);

  const handleCheckout = async () => {
    setStripeLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/payments/checkout`, {
        method: "POST",
        headers: await getAuthHeader(),
        body: JSON.stringify({
          plan: planKey,
          period,
        }),
      });
      if (!res.ok) throw new Error("Checkout failed");
      const { url } = await res.json();
      window.location.href = checkoutDestination(url);
    } catch (err) {
      toast.error("Failed to initialize checkout");
    } finally {
      setStripeLoading(false);
    }
  };

  if (!user || !selection || loading) return null;

  return (
    <div className="relative min-h-screen bg-background flex items-center justify-center px-4">
      <div className="pointer-events-none absolute inset-0 bg-mesh opacity-60" aria-hidden />

      <Link
        to="/"
        className="absolute top-6 left-6 flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground transition-colors"
      >
        <ArrowLeft className="h-4 w-4" />
        Back
      </Link>

      <div className="relative w-full max-w-lg animate-fade-in-up">
        <div className="rounded-3xl border border-border bg-gradient-card p-8 backdrop-blur-md shadow-2xl">
          {/* Header */}
          <div className="mb-6 flex flex-col items-center gap-3 text-center">
            <div className="flex h-14 w-14 items-center justify-center overflow-hidden rounded-2xl shadow-glow animate-float">
              <img src="/logo.png" alt="Logo" className="h-full w-full object-cover" />
            </div>
            <div>
              <p className="text-xs font-semibold uppercase tracking-widest text-primary-glow">
                <Sparkles className="mr-1 inline h-3.5 w-3.5" />
                Upgrade to {plan.name}
              </p>
              <h1 className="mt-1 text-2xl font-extrabold">Complete your purchase</h1>
              <p className="mt-1 text-sm text-muted-foreground">
                Signed in as{" "}
                <span className="font-semibold text-foreground">{user.email}</span>
              </p>
            </div>
          </div>

          {/* Plan summary */}
          <div
            className={cn(
              "mb-6 rounded-2xl border p-5",
              planKey === "enterprise"
                ? "border-primary/60 bg-primary/5"
                : "border-primary/40 bg-primary/5"
            )}
          >
            <div className="flex items-baseline justify-between">
              <p className="text-lg font-bold">{plan.name} Plan</p>
              <div className="text-right">
                <span className="text-3xl font-extrabold text-gradient">${price}</span>
                <span className="ml-1 text-sm text-muted-foreground">{periodLabel}</span>
              </div>
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              Billed {period === "1week" ? "weekly" : "monthly"}, cancel anytime
            </p>
            <ul className="mt-4 space-y-2">
              {plan.features.map((f) => (
                <li key={f} className="flex items-center gap-2 text-sm text-foreground/90">
                  <Check className="h-4 w-4 shrink-0 text-severity-safe" />
                  {f}
                </li>
              ))}
            </ul>
          </div>

          {/* Pay button */}
          <NeonEdgeButton
            id="checkout-pay-btn"
            onClick={handleCheckout}
            disabled={stripeLoading}
            neonColor={planKey === "enterprise" ? "amber" : "emerald"}
            fullWidth
            size="lg"
            icon={
              stripeLoading ? (
                <span className="h-4 w-4 animate-spin rounded-full border-2 border-white border-t-transparent" />
              ) : (
                <CreditCard className="h-4 w-4" />
              )
            }
          >
            Pay ${price} {periodLabel}
          </NeonEdgeButton>

          <p className="mt-4 flex items-center justify-center gap-1.5 text-xs text-muted-foreground">
            <Lock className="h-3 w-3" />
            Secure payment via Lemon Squeezy — your card data never touches our servers
          </p>
        </div>
      </div>
    </div>
  );
}
