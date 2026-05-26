import { useState, useEffect } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Shield, Mail, Lock, Github, Sparkles } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { cn } from "@/lib/utils";
import { toast } from "sonner";
import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";

export default function Login() {
  const { user, loading: authLoading, signInWithEmail, signUpWithEmail, signInWithGoogle } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();

  const plan = params.get("plan") ?? "";
  const period = params.get("period") ?? "monthly";

  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);

  const planLabel =
    plan === "enterprise" ? "Enterprise" : plan === "pro" ? "Pro" : null;

  const afterAuth = () => {
    if (plan === "pro" || plan === "enterprise") {
      navigate(`/checkout?plan=${plan}&period=${period}`);
    } else {
      navigate("/dashboard");
    }
  };

  useEffect(() => {
    if (user && !authLoading) {
      afterAuth();
    }
  }, [user, authLoading, plan, period, navigate]);

  const handleEmailAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email || !password) {
      toast.error("Please fill in all fields");
      return;
    }
    setLoading(true);
    try {
      if (mode === "signin") {
        await signInWithEmail(email, password);
        toast.success("Welcome back!");
      } else {
        await signUpWithEmail(email, password);
        toast.success("Account created! Check your email to confirm.");
      }
      afterAuth();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  const handleGoogle = async () => {
    try {
      // Save pending plan so AuthCallback can redirect correctly after OAuth
      if (plan) {
        sessionStorage.setItem("pending_plan", plan);
        sessionStorage.setItem("pending_period", period);
      }
      await signInWithGoogle();
      // Google OAuth redirects — afterAuth handled by /auth/callback
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Google login failed");
    }
  };

  const handleGithub = () => {
    toast.error("GitHub authentication is not configured yet.");
  };

  return (
    <div className="min-h-screen bg-[#060A0E] flex flex-col font-sans">
      <NavBar />
      
      <div className="flex-1 flex flex-col items-center justify-center px-4 py-12">
        <div className="w-full max-w-md animate-fade-in-up">
          
          {/* Header */}
          <div className="mb-8 flex flex-col items-center text-center">
            <div className="mb-6 flex h-12 w-12 items-center justify-center overflow-hidden rounded-xl shadow-sm">
              <img src="/logo.png" alt="Logo" className="h-full w-full object-cover" />
            </div>
            
            <h1 className="text-3xl font-extrabold tracking-tight text-white">
              {mode === "signin" ? "Welcome back" : "Create an account"}
            </h1>
            
            {planLabel ? (
              <p className="mt-2 text-sm text-muted-foreground">
                <span className="inline-flex items-center gap-1 font-semibold text-primary">
                  <Sparkles className="h-3.5 w-3.5" /> {planLabel} Plan
                </span>{" "}
                — {mode === "signup" ? "Create your account to continue" : "Sign in to continue"}
              </p>
            ) : (
              <p className="mt-2 text-sm text-muted-foreground">
                {mode === "signin" 
                  ? "Sign in to your VibeSecurity account to view your scans."
                  : "Sign up to start securing your applications with VibeSecurity."}
              </p>
            )}
          </div>

          {/* Login Card */}
          <div className="rounded-xl border border-[#1E1E2E] bg-[#111118]/80 p-8 shadow-2xl backdrop-blur-sm">
            
            {/* OAuth Buttons */}
            <div className="space-y-3">
              <button
                onClick={handleGithub}
                className="flex w-full items-center justify-center gap-3 rounded-md border border-[#1E1E2E] bg-[#16161F] px-4 py-3 text-sm font-semibold text-white transition-all hover:bg-white/[0.02]"
              >
                <Github className="h-5 w-5" />
                Continue with GitHub
              </button>
              
              <button
                onClick={handleGoogle}
                className="flex w-full items-center justify-center gap-3 rounded-md border border-[#1E1E2E] bg-[#16161F] px-4 py-3 text-sm font-semibold text-white transition-all hover:bg-white/[0.02]"
              >
                {/* Google SVG */}
                <svg className="h-5 w-5" viewBox="0 0 24 24">
                  <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
                  <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
                  <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" />
                  <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" />
                </svg>
                Continue with Google
              </button>
            </div>

            {/* Divider */}
            <div className="relative my-8 flex items-center justify-center">
              <div className="absolute inset-0 flex items-center">
                <div className="w-full border-t border-[#1E1E2E]" />
              </div>
              <div className="relative bg-[#111118] px-4 text-xs text-[#8B8BA7]">
                or {mode === "signin" ? "sign in" : "sign up"} with email
              </div>
            </div>

            {/* Email Form */}
            <form onSubmit={handleEmailAuth} className="space-y-5">
              <div>
                <label className="mb-2 block text-xs font-semibold text-[#8B8BA7]">
                  Email address
                </label>
                <div className="relative">
                  <Mail className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground/60" />
                  <input
                    id="login-email"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    autoComplete="email"
                    className="w-full rounded-lg border border-[#1E1E2E] bg-[#16161F] py-3 pl-10 pr-3 text-sm text-white placeholder:text-muted-foreground/40 outline-none transition-all focus:border-[#00D68F] focus:bg-[#111118]"
                  />
                </div>
              </div>

              <div>
                <div className="mb-2 flex items-center justify-between">
                  <label className="text-xs font-semibold text-[#8B8BA7]">
                    Password
                  </label>
                  {mode === "signin" && (
                    <a href="#" className="text-xs font-semibold text-[#00D68F] transition-colors hover:text-[#00D68F]/80">
                      Forgot password?
                    </a>
                  )}
                </div>
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground/60" />
                  <input
                    id="login-password"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    autoComplete={mode === "signin" ? "current-password" : "new-password"}
                    className="w-full rounded-lg border border-[#1E1E2E] bg-[#16161F] py-3 pl-10 pr-3 text-sm text-white placeholder:text-muted-foreground/40 outline-none transition-all focus:border-[#00D68F] focus:bg-[#111118]"
                  />
                </div>
                {mode === "signup" && (
                  <p className="mt-1.5 text-xs text-muted-foreground">Minimum 8 characters</p>
                )}
              </div>

              <button
                id="login-submit"
                type="submit"
                disabled={loading}
                className="mt-2 flex w-full h-12 items-center justify-center rounded-md bg-[#00D68F] text-sm font-bold text-[#060A0E] transition-all hover:bg-[#00D68F]/90 disabled:opacity-60"
              >
                {loading ? (
                  <span className="h-5 w-5 animate-spin rounded-full border-2 border-[#060A0E] border-t-transparent" />
                ) : mode === "signin" ? (
                  "Sign In"
                ) : (
                  "Create Account"
                )}
              </button>
            </form>
          </div>

          {/* Toggle Mode */}
          <p className="mt-8 text-center text-sm text-[#8B8BA7]">
            {mode === "signin" ? "Don't have an account? " : "Already have an account? "}
            <button
              onClick={() => setMode(mode === "signin" ? "signup" : "signin")}
              className="font-bold text-[#00D68F] transition-colors hover:text-[#00D68F]/80"
            >
              {mode === "signin" ? "Create one" : "Sign in"}
            </button>
          </p>
          
        </div>
      </div>
      
      <Footer />
    </div>
  );
}
