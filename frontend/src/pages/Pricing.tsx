import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Shield, Check, X, Plus, Minus } from "lucide-react";
import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";
import { cn } from "@/lib/utils";

const faqs = [
  {
    q: "How long does a scan take?",
    a: "Most scans complete in under 60 seconds. Larger applications with many endpoints may take up to 2-3 minutes.",
  },
  {
    q: "Do you store my scan results?",
    a: "We only store scan results if you are signed into an account. Free tier retains history for 7 days, while Pro retains it unlimited. You can delete your history at any time.",
  },
  {
    q: "Can I scan localhost or internal apps?",
    a: "Currently, our URL scanner only works with publicly accessible URLs. However, you can use our Code Paste feature to scan internal code snippets directly.",
  },
  {
    q: "What happens after I find vulnerabilities?",
    a: "We provide detailed remediation steps for each vulnerability found, along with references to official documentation and security standards.",
  },
  {
    q: "Can I cancel anytime?",
    a: "Yes! You can cancel your Pro subscription at any time from your dashboard. You'll retain Pro features until the end of your billing cycle.",
  },
];

export default function Pricing() {
  const navigate = useNavigate();
  const [openFaq, setOpenFaq] = useState<number | null>(null);

  const toggleFaq = (i: number) => {
    setOpenFaq(openFaq === i ? null : i);
  };

  return (
    <div className="min-h-screen bg-[#060A0E] text-foreground font-sans">
      <NavBar />

      {/* Header Section */}
      <div className="pt-20 pb-12 px-4 text-center">
        <h1 className="text-4xl sm:text-5xl font-extrabold tracking-tight text-white mb-4">
          Choose your plan
        </h1>
        <p className="text-[#8B8BA7] max-w-xl mx-auto">
          Start free and upgrade when you need advanced scanning, unlimited audits, and priority support.
        </p>
      </div>

      {/* Pricing Cards */}
      <div className="max-w-6xl mx-auto px-4 grid lg:grid-cols-3 gap-8 mb-24">
        {/* Free Plan */}
        <div className="rounded-2xl border border-[#1E1E2E] bg-[#111118]/80 p-8 flex flex-col backdrop-blur-sm">
          <div className="mb-6">
            <h2 className="text-2xl font-bold text-white mb-2">Free</h2>
            <p className="text-sm text-[#8B8BA7]">
              Scan any live URL instantly. No signup needed.
            </p>
          </div>
          <div className="mb-6 flex items-end gap-1">
            <span className="text-5xl font-extrabold text-white">$0</span>
            <span className="text-[#8B8BA7] mb-1">/month</span>
          </div>
          <button
            onClick={() => navigate("/login")}
            className="w-full py-3 px-4 rounded-md border border-[#1E1E2E] bg-[#16161F] text-white font-bold transition-colors hover:bg-white/[0.02] mb-8"
          >
            Start free
          </button>
          <div className="flex-1 space-y-4">
            {[
              "Unlimited URL scans",
              "URL security scan",
              "Issue names & severity",
            ].map((feature, i) => (
              <div key={i} className="flex items-start gap-3">
                <Check className="w-5 h-5 text-[#00D68F] shrink-0" />
                <span className="text-sm text-[#8B8BA7]">{feature}</span>
              </div>
            ))}
            {[
              "AI-generated fix code",
              "Schema & Env Var scanning",
              "Code Paste scanning",
              "Saved scan history",
              "Dashboard",
            ].map((feature, i) => (
              <div key={i} className="flex items-start gap-3 opacity-50">
                <X className="w-5 h-5 text-[#8B8BA7] shrink-0" />
                <span className="text-sm text-[#8B8BA7] line-through">{feature}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Pro Plan */}
        <div className="rounded-2xl border border-[#00D68F]/30 bg-[#111118]/80 p-8 flex flex-col backdrop-blur-sm relative shadow-[0_0_40px_-10px_rgba(0,214,143,0.15)]">
          <div className="absolute -top-4 left-1/2 -translate-x-1/2 bg-[#00D68F]/20 text-[#00D68F] px-4 py-1 rounded-full text-xs font-bold border border-[#00D68F]/30">
            Most Popular
          </div>
          <div className="mb-6">
            <h2 className="text-2xl font-bold text-white mb-2">Pro</h2>
            <p className="text-sm text-[#8B8BA7]">
              Everything you need to ship securely.
            </p>
          </div>
          <div className="mb-6 flex items-end gap-1">
            <span className="text-5xl font-extrabold text-white">$9</span>
            <span className="text-[#8B8BA7] mb-1">/month</span>
          </div>
          <button
            onClick={() => navigate("/login?plan=pro")}
            className="w-full py-3 px-4 rounded-md bg-[#00D68F] text-[#060A0E] font-bold transition-transform hover:scale-[1.02] hover:bg-[#00D68F]/90 mb-3"
          >
            Upgrade to Pro
          </button>
          <button
            onClick={() => navigate("/login?plan=pro&period=1week")}
            className="w-full py-2 px-4 rounded-md border border-[#00D68F]/30 bg-transparent text-[#00D68F] text-sm font-semibold transition-colors hover:bg-[#00D68F]/10 mb-8"
          >
            Start 1-Week Trial for $5
          </button>
          <div className="flex-1 space-y-4">
            {[
              "Everything in Free",
              "AI-generated fix code",
              "Schema & Env Var scanning",
              "Code Paste scanning",
              "Dashboard with 10 saved scans",
              "Email support",
            ].map((feature, i) => (
              <div key={i} className="flex items-start gap-3">
                <Check className="w-5 h-5 text-[#00D68F] shrink-0" />
                <span className="text-sm text-[#8B8BA7]">{feature}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Enterprise Plan */}
        <div className="rounded-2xl border border-[#1E1E2E] bg-[#111118]/80 p-8 flex flex-col backdrop-blur-sm">
          <div className="mb-6">
            <h2 className="text-2xl font-bold text-white mb-2">Enterprise</h2>
            <p className="text-sm text-[#8B8BA7]">
              For teams and serious projects.
            </p>
          </div>
          <div className="mb-6 flex items-end gap-1">
            <span className="text-5xl font-extrabold text-white">$19</span>
            <span className="text-[#8B8BA7] mb-1">/month</span>
          </div>
          <button
            onClick={() => navigate("/login?plan=enterprise")}
            className="w-full py-3 px-4 rounded-md border border-[#1E1E2E] bg-[#16161F] text-white font-bold transition-colors hover:bg-white/[0.02] mb-8"
          >
            Get Enterprise
          </button>
          <div className="flex-1 space-y-4">
            {[
              "Everything in Pro",
              "Continuous Monitoring",
              "Unlimited saved scans",
              "Unlimited projects",
              "Priority support",
            ].map((feature, i) => (
              <div key={i} className="flex items-start gap-3">
                <Check className="w-5 h-5 text-[#00D68F] shrink-0" />
                <span className="text-sm text-[#8B8BA7]">{feature}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Plan Comparison */}
      <div className="max-w-4xl mx-auto px-4 mb-24">
        <h2 className="text-2xl font-bold text-center text-white mb-8">Plan Comparison</h2>
        <div className="bg-[#111118]/80 border border-[#1E1E2E] rounded-2xl overflow-hidden backdrop-blur-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#1E1E2E] text-xs font-bold tracking-wider text-[#8B8BA7] uppercase">
                  <th className="py-5 px-6 font-bold w-2/5">Feature</th>
                  <th className="py-5 px-6 font-bold text-center">Free</th>
                  <th className="py-5 px-6 font-bold text-center text-[#00D68F]">Pro</th>
                  <th className="py-5 px-6 font-bold text-center text-[#00D68F]">Enterprise</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E1E2E]">
                {[
                  { feature: "URL scans", free: "Unlimited", pro: "Unlimited", ent: "Unlimited", proColor: true },
                  { feature: "AI-generated fix code", free: false, pro: true, ent: true },
                  { feature: "Schema & Env Var scanning", free: false, pro: true, ent: true },
                  { feature: "Code Paste scanning", free: false, pro: true, ent: true },
                  { feature: "Dashboard", free: false, pro: true, ent: true },
                  { feature: "Saved scan history", free: false, pro: "10 scans", ent: "Unlimited", proColor: true },
                  { feature: "Projects", free: "1", pro: "1", ent: "Unlimited", proColor: true },
                  { feature: "Continuous Monitoring", free: false, pro: false, ent: true },
                  { feature: "Support", free: "None", pro: "Email", ent: "Priority", proColor: true },
                ].map((row, i) => (
                  <tr key={i} className="hover:bg-white/[0.02] transition-colors">
                    <td className="py-5 px-6 text-[#8B8BA7] font-medium">{row.feature}</td>
                    <td className="py-5 px-6 text-center text-[#8B8BA7]">
                      {row.free === true ? (
                        <Check className="w-4 h-4 mx-auto text-[#00D68F]" />
                      ) : row.free === false ? (
                        <X className="w-4 h-4 mx-auto text-[#8B8BA7]/50" />
                      ) : (
                        row.free
                      )}
                    </td>
                    <td className="py-5 px-6 text-center">
                      {row.pro === true ? (
                        <Check className="w-4 h-4 mx-auto text-[#00D68F]" />
                      ) : row.pro === false ? (
                        <X className="w-4 h-4 mx-auto text-[#8B8BA7]/50" />
                      ) : (
                        <span className={cn(row.proColor ? "text-[#00D68F] font-semibold" : "text-white")}>
                          {row.pro}
                        </span>
                      )}
                    </td>
                    <td className="py-5 px-6 text-center">
                      {row.ent === true ? (
                        <Check className="w-4 h-4 mx-auto text-[#00D68F]" />
                      ) : row.ent === false ? (
                        <X className="w-4 h-4 mx-auto text-[#8B8BA7]/50" />
                      ) : (
                        <span className={cn(row.proColor ? "text-[#00D68F] font-semibold" : "text-white")}>
                          {row.ent}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* FAQ */}
      <div className="max-w-3xl mx-auto px-4 mb-24">
        <h2 className="text-2xl font-bold text-center text-white mb-8">Frequently Asked Questions</h2>
        <div className="space-y-3">
          {faqs.map((faq, i) => (
            <div
              key={i}
              className="border border-[#1E1E2E] bg-[#111118]/80 rounded-xl overflow-hidden backdrop-blur-sm"
            >
              <button
                onClick={() => toggleFaq(i)}
                className="w-full px-6 py-4 flex items-center justify-between text-left text-sm font-semibold text-[#8B8BA7] hover:text-white transition-colors"
              >
                {faq.q}
                {openFaq === i ? (
                  <Minus className="w-4 h-4 shrink-0" />
                ) : (
                  <Plus className="w-4 h-4 shrink-0" />
                )}
              </button>
              {openFaq === i && (
                <div className="px-6 pb-4 text-sm text-[#8B8BA7]/80 leading-relaxed">
                  {faq.a}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Bottom CTA */}
      <div className="text-center pb-24 px-4">
        <p className="text-sm text-[#8B8BA7] mb-4">Still not sure? Start with a free scan.</p>
        <button
          onClick={() => navigate("/audit")}
          className="inline-flex items-center gap-2 px-6 py-3 rounded-md bg-[#00D68F] text-[#060A0E] font-bold transition-transform hover:scale-105"
        >
          <img src="/logo.png" alt="" className="w-5 h-5 rounded-sm" />
          Run Your First Scan
        </button>
      </div>

      <Footer />
    </div>
  );
}
