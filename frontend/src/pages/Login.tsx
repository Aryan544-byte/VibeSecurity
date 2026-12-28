import { checkoutSelection } from "@/lib/checkout";
import { z } from "zod";
import { useState, useEffect, useCallback } from "react";
import { Link, useNavigate, useSearchParams, useLocation } from "react-router-dom";
import { Mail, Lock, Github, Sparkles } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { toast } from "sonner";
import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";
import { SignUp } from "@/components/ui/sign-up";
import { GlitchText } from "@/components/ui/glitch-text";

export default function Login() {
  const { user, loading: authLoading, signInWithEmail, signUpWithEmail, signInWithGoogle } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [params] = useSearchParams();

  const selection = checkoutSelection(params.get("plan"), params.get("period"));
  const plan = selection?.plan;
  const period = selection?.period ?? "monthly";

  const [mode, setMode] = useState<"signin" | "signup">(
    location.pathname === "/signup" || params.get("mode") === "signup" ? "signup" : "signin"
  );
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const planLabel =
    plan === "enterprise" ? "Enterprise" : plan === "pro" ? "Pro" : null;

  const afterAuth = useCallback(() => {
    if (plan === "pro" || plan === "enterprise") {
      navigate(`/checkout?plan=${plan}&period=${period}`);
    } else {
      navigate("/dashboard");
    }
  }, [plan, period, navigate]);

  useEffect(() => {
    if (user && !authLoading) {
      afterAuth();
    }
  }, [user, authLoading, afterAuth]);

  const handleEmailAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email || !password) {
      toast.error("Please fill in all fields");
      return;
    }
    setLoading(true);
    setAuthError(null);
    try {
      await signInWithEmail(z.email().parse(email.trim()), password);
      toast.success("Welcome back!");
      afterAuth();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Authentication failed";
      setAuthError(msg);
      toast.error(msg);
    } finally {
      setLoading(false);
    }
  };

  const handleGoogle = async () => {
    try {
      if (plan) {
        sessionStorage.setItem("pending_plan", plan);
        sessionStorage.setItem("pending_period", period);
      }
      await signInWithGoogle();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Google login failed");
    }
  };

  const handleGithub = () => {
    toast.error("GitHub authentication is not configured yet.");
  };

  return (
    <div className="min-h-screen bg-[#060A0E]/95 flex flex-col font-sans relative z-10">
      <NavBar />
      
      <div className="flex-1 flex flex-col items-center justify-center px-4 py-12">
        <div className="w-full max-w-md animate-fade-in-up">
          
          {mode === "signup" ? (
            <SignUp
              title={planLabel ? `Create an account — ${planLabel}` : "Create an account"}
              description={
                planLabel
                  ? `Sign up to continue to ${planLabel} plan checkout`
                  : "Sign up to start securing your applications with VibeSecurity"
              }
              logo={
                <div className="mb-2 flex h-12 w-12 items-center justify-center overflow-hidden rounded-full shadow-sm border border-white/10 bg-[#111118]">
                  <img src="/logo.png" alt="Logo" className="h-full w-full object-cover" />
                </div>
              }
              isLoading={loading}
              error={authError}
              onSubmit={async (data) => {
                setLoading(true);
                setAuthError(null);
                try {
                  await signUpWithEmail(z.email().parse(data.email.trim()), data.password);
                  toast.success("Account created! Check your email to confirm.");
                  afterAuth();
                } catch (err) {
                  const msg = err instanceof Error ? err.message : "Failed to create account";
                  setAuthError(msg);
                  toast.error(msg);
                } finally {
                  setLoading(false);
                }
              }}
              onSignInClick={() => {
                setMode("signin");
                setAuthError(null);
              }}
              onSocialSignUp={(provider) => {
                if (provider === "google") {
                  handleGoogle();
                } else {
                  handleGithub();
                }
              }}
            />
          ) : (
            <>
              {/* Header */}
              <div className="mb-8 flex flex-col items-center text-center">
                <div className="mb-6 flex h-12 w-12 items-center justify-center overflow-hidden rounded-full shadow-sm border border-white/10 bg-[#111118]">
                  <img src="/logo.png" alt="Logo" className="h-full w-full object-cover" />
                </div>
                
                <GlitchText
                  text="Welcome back"
                  variant="rgb-split"
                  color1="#00D68F"
                  color2="#38BDF8"
                  intensity="low"
                  repeatDelay={5}
                  as="h1"
                  className="text-3xl font-extrabold tracking-tight text-white"
                />
                
                {planLabel ? (
                  <p className="mt-2 text-sm text-muted-foreground">
                    <span className="inline-flex items-center gap-1 font-semibold text-primary">
                      <Sparkles className="h-3.5 w-3.5" /> {planLabel} Plan
                    </span>{" "}
                    — Sign in to continue
                  </p>
                ) : (
                  <p className="mt-2 text-sm text-muted-foreground">
                    Sign in to your VibeSecurity account to view your scans.
                  </p>
                )}
              </div>

              {/* Login Card */}
              <div className="rounded-[24px] border border-white/10 bg-[#0B1015]/95 p-8 shadow-2xl backdrop-blur-xl">
                
                {/* OAuth Buttons */}
                <div className="space-y-3">
                  <div className="grid grid-cols-2 gap-2.5">
                    <button
                      onClick={handleGithub}
                      className="flex items-center justify-center gap-2 rounded-full border border-white/10 bg-[#141B22] px-3 py-2.5 text-xs font-semibold text-white transition-all duration-300 hover:bg-[#1A232D] hover:border-white/20 hover:scale-105 active:scale-[0.98]"
                    >
                      <Github className="h-4 w-4" />
                      GitHub
                    </button>
                    
                    <button
                      onClick={handleGoogle}
                      className="flex items-center justify-center gap-2 rounded-full border border-white/10 bg-[#141B22] px-3 py-2.5 text-xs font-semibold text-white transition-all duration-300 hover:bg-[#1A232D] hover:border-white/20 hover:scale-105 active:scale-[0.98]"
                    >
                      <svg className="h-4 w-4" viewBox="0 0 24 24">
                        <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
                        <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
                        <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" />
                        <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" />
                      </svg>
                      Google
                    </button>
                  </div>
                </div>

                {/* Divider */}
                <div className="relative my-6 flex items-center justify-center">
                  <div className="absolute inset-0 flex items-center">
                    <div className="w-full border-t border-white/10" />
                  </div>
                  <div className="relative bg-[#0B1015] px-3 text-[10px] uppercase font-mono tracking-widest text-neutral-400">
                    or continue with email
                  </div>
                </div>

                {/* Email Form */}
                <form onSubmit={handleEmailAuth} className="space-y-4">
                  <div className="space-y-1.5">
                    <label className="block text-xs font-semibold text-neutral-300">
                      Email address
                    </label>
                    <div className="relative">
                      <Mail className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-neutral-400" />
                      <input
                        id="login-email"
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="you@example.com"
                        autoComplete="email"
                        className="w-full rounded-full border border-white/10 bg-[#141B22] py-2.5 pl-10 pr-3 text-sm text-white placeholder:text-neutral-500 outline-none transition-all focus:border-[#00D68F] focus:bg-[#161F28]"
                      />
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <label className="text-xs font-semibold text-neutral-300">
                        Password
                      </label>
                      <a href="#" className="text-xs font-semibold text-[#00D68F] transition-colors hover:text-[#00D68F]/80">
                        Forgot password?
                      </a>
                    </div>
                    <div className="relative">
                      <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-neutral-400" />
                      <input
                        id="login-password"
                        type="password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="••••••••"
                        autoComplete="current-password"
                        className="w-full rounded-full border border-white/10 bg-[#141B22] py-2.5 pl-10 pr-3 text-sm text-white placeholder:text-neutral-500 outline-none transition-all focus:border-[#00D68F] focus:bg-[#161F28]"
                      />
                    </div>
                  </div>

                  <NeonEdgeButton
                    id="login-submit"
                    type="submit"
                    disabled={loading}
                    neonColor="emerald"
                    size="md"
                    className="w-full justify-center mt-3 font-bold"
                  >
                    {loading ? (
                      <span className="h-5 w-5 animate-spin rounded-full border-2 border-[#00D68F] border-t-transparent" />
                    ) : (
                      "Sign In"
                    )}
                  </NeonEdgeButton>
                </form>
              </div>

              {/* Toggle Mode */}
              <p className="mt-8 text-center text-sm text-neutral-400">
                Don't have an account?{" "}
                <button
                  onClick={() => {
                    setMode("signup");
                    setAuthError(null);
                  }}
                  className="font-bold text-[#00D68F] transition-colors hover:text-[#00D68F]/80 cursor-pointer"
                >
                  Create one
                </button>
              </p>
            </>
          )}
          
        </div>
      </div>
      
      <Footer />
    </div>
  );
}
