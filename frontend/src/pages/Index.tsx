import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "@/context/AuthContext";
import { 
  Shield, 
  KeyRound, 
  Database, 
  Server, 
  Bug, 
  FileText, 
  Box,
  Link2,
  Scan,
  Sparkles,
  ToggleLeft,
  ToggleRight,
  ArrowRight,
  Mouse,
  LogIn
} from "lucide-react";
import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";
import { AnimatedBackground } from "@/components/AnimatedBackground";
import { SparklesCore } from "@/components/ui/sparkles-core";
import { GlitchText } from "@/components/ui/glitch-text";
import { cn } from "@/lib/utils";

const features = [
  {
    icon: <KeyRound className="h-6 w-6 text-severity-critical" />,
    badgeColor: "bg-severity-critical/10",
    title: "Exposed API Keys",
    body: "Detects accidentally committed secret keys in public JavaScript bundles - OpenAI, Stripe, AWS, and more.",
  },
  {
    icon: <Database className="h-6 w-6 text-severity-medium" />,
    badgeColor: "bg-severity-medium/10",
    title: "Database Vulnerabilities",
    body: "Tests Supabase RLS and Firebase security rules for misconfigurations exposing your data.",
  },
  {
    icon: <Server className="h-6 w-6 text-severity-info" />,
    badgeColor: "bg-severity-info/10",
    title: "Infrastructure Flaws",
    body: "Checks for rate limit gaps, open S3 buckets, and wildcard CORS configurations.",
  },
  {
    icon: <Bug className="h-6 w-6 text-severity-high" />,
    badgeColor: "bg-severity-high/10",
    title: "Classic Exploits",
    body: "Scans for SSRF, broken JWT tokens, path traversal, and outdated packages with known CVEs.",
  },
  {
    icon: <FileText className="h-6 w-6 text-severity-safe" />,
    badgeColor: "bg-severity-safe/10",
    title: "Information Leaks",
    body: "Finds exposed .env files, admin panels, debug modes, and stack traces in production.",
  },
  {
    icon: <Box className="h-6 w-6 text-severity-medium" />,
    badgeColor: "bg-severity-medium/10",
    title: "Dependency Audit",
    body: "Checks your NPM packages against known vulnerability databases for critical CVEs.",
  },
];

const Index = () => {
  const heroRef = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();
  const { user } = useAuth();

  useEffect(() => {
    if (window.location.hash.includes("access_token=")) {
      navigate(`/auth/callback${window.location.hash}`, { replace: true });
    }
  }, [navigate]);

  return (
    <div className="relative min-h-screen bg-[#060A0E]/95">
      <NavBar />

      {/* HERO SECTION */}
      <section ref={heroRef} className="relative flex min-h-[90vh] flex-col items-center justify-center overflow-hidden">
        <AnimatedBackground />

        {/* Blue/Cyan radial overlay behind sparkles */}
        <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_center,_var(--tw-gradient-stops))] from-[#00D68F]/15 via-[#060A0E]/60 to-[#060A0E] z-0" />

        {/* EASYUI SPARKLES CORE (Mixed Shapes: Circles, Stars, Crosses with Repulse Cursor Dynamics) */}
        <div className="absolute inset-0 pointer-events-none z-0 overflow-hidden">
          <SparklesCore
            id="hero-easyui-sparkles"
            background="transparent"
            minSize={0.8}
            maxSize={2.4}
            particleDensity={14}
            particleShape="mixed"
            cursorMode="repulse"
            cursorRadius={170}
            speed={0.4}
            twinkle
            twinkleSpeed={0.8}
            interactive={true}
            particleColor="#FFFFFF"
            particleColors={["#FFFFFF", "#F8FAFC", "#E2E8F0", "#38BDF8", "#00D68F"]}
            className="w-full h-full"
            opacity={0.85}
          />
        </div>

        <div className="container relative z-10 mx-auto flex flex-col items-center px-6 text-center animate-fade-in-up">

          <h1 className="max-w-4xl text-5xl font-extrabold tracking-tight sm:text-7xl">
            <GlitchText
              text="Your Code's Security,"
              variant="rgb-split"
              color1="#00D68F"
              color2="#38BDF8"
              intensity="medium"
              repeatDelay={4}
              as="span"
              className="text-5xl font-extrabold tracking-tight sm:text-7xl text-white"
            />
            <br />
            <GlitchText
              text="Automated"
              variant="slice"
              color1="#00D68F"
              color2="#38BDF8"
              intensity="high"
              repeatDelay={3.5}
              as="span"
              className="text-5xl font-extrabold tracking-tight sm:text-7xl text-white"
            />
          </h1>
          <p className="mt-6 max-w-2xl text-lg text-[#8B8BA7]">
            VibeSecurity scans your web apps for vulnerabilities before malicious hackers can exploit them. Built for developers who ship fast.
          </p>

          <div className="mt-10 flex flex-col sm:flex-row items-center justify-center gap-4 w-full">
            <NeonEdgeButton
              as={Link}
              to="/audit"
              size="lg"
              neonColor="emerald"
            >
              Start Your First Scan →
            </NeonEdgeButton>
            {!user && (
              <Link
                to="/login"
                className="flex h-12 items-center justify-center gap-2 rounded-full border border-emerald-500/50 bg-emerald-500/15 px-8 text-sm font-bold text-white backdrop-blur-md transition-all duration-300 hover:bg-emerald-500/25 hover:border-emerald-400 hover:scale-105 active:scale-95 shadow-[0_0_20px_rgba(0,214,143,0.3)] cursor-pointer"
              >
                <LogIn className="h-4 w-4 text-emerald-400" />
                <span>Log In / Sign In →</span>
              </Link>
            )}
          </div>
          {!user && (
            <p className="mt-4 text-sm text-[#8B8BA7]">
              Already have an account?{" "}
              <Link to="/login" className="text-emerald-400 font-bold hover:underline inline-flex items-center gap-1">
                Log in here →
              </Link>
            </p>
          )}
        </div>

        {/* Scroll indicator */}
        <div className="absolute bottom-10 left-1/2 -translate-x-1/2 animate-bounce flex h-10 w-6 items-start justify-center rounded-full border-2 border-[#1E1E2E] p-1">
          <div className="h-2 w-1 rounded-full bg-[#00D68F]" />
        </div>
      </section>

      {/* GLITCH TEXT CYBER THREAT TICKER */}
      <section className="relative overflow-hidden border-y border-white/10 bg-[#070C10]/90 py-7 z-10 shadow-[inset_0_1px_0_rgba(255,255,255,0.05)]">
        <div className="container mx-auto px-4 flex flex-col items-center justify-center gap-3 select-none">
          {/* Main Cyber Glitch Row */}
          <div className="flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-center">
            <GlitchText
              text="⚡ REAL-TIME SECURITY AUDIT"
              variant="rgb-split"
              color1="#00D68F"
              color2="#38BDF8"
              intensity="medium"
              repeatDelay={2}
              className="text-lg sm:text-2xl md:text-3xl font-extrabold tracking-wider text-white uppercase"
            />
            <span className="text-white/20 hidden sm:inline select-none">•</span>
            <GlitchText
              text="ZERO CONFIG SCANNER"
              variant="slice"
              color1="#38BDF8"
              color2="#00D68F"
              intensity="high"
              repeatDelay={3}
              className="text-lg sm:text-2xl md:text-3xl font-extrabold tracking-wider text-emerald-400 uppercase"
            />
            <span className="text-white/20 hidden sm:inline select-none">•</span>
            <GlitchText
              text="CVE INTELLIGENCE"
              variant="rgb-split"
              color1="#F59E0B"
              color2="#00D68F"
              intensity="medium"
              repeatDelay={2.5}
              className="text-lg sm:text-2xl md:text-3xl font-extrabold tracking-wider text-white uppercase"
            />
          </div>

          {/* Secondary Matrix Scramble & Threat Tokens */}
          <div className="flex flex-wrap items-center justify-center gap-x-4 gap-y-1.5 opacity-80">
            <GlitchText
              text="🛡️ SUPABASE RLS"
              variant="scramble"
              color1="#00D68F"
              className="text-xs sm:text-sm font-semibold tracking-widest text-[#8B8BA7] uppercase font-mono"
            />
            <span className="text-white/15">•</span>
            <GlitchText
              text="FIREWALL RULES"
              variant="vhs"
              color1="#38BDF8"
              className="text-xs sm:text-sm font-semibold tracking-widest text-[#8B8BA7] uppercase font-mono"
            />
            <span className="text-white/15">•</span>
            <GlitchText
              text="API SECRETS"
              variant="pulse"
              color1="#00D68F"
              color2="#F43F5E"
              className="text-xs sm:text-sm font-semibold tracking-widest text-emerald-400/90 uppercase font-mono"
            />
            <span className="text-white/15">•</span>
            <GlitchText
              text="OWASP TOP 10"
              variant="rgb-split"
              color1="#38BDF8"
              className="text-xs sm:text-sm font-semibold tracking-widest text-[#8B8BA7] uppercase font-mono"
            />
            <span className="text-white/15">•</span>
            <GlitchText
              text="DEPENDENCY AUDITING"
              variant="scramble"
              color1="#00D68F"
              className="text-xs sm:text-sm font-semibold tracking-widest text-[#8B8BA7] uppercase font-mono"
            />
          </div>
        </div>
      </section>

      {/* WHAT VIBE SECURITY SCANS FOR */}
      <section className="bg-[#060A0E]/95 py-24 relative z-10">
        <div className="container mx-auto px-6">
          <div className="mb-16 text-center">
            <GlitchText
              text="What VibeSecurity Scans For"
              variant="rgb-split"
              color1="#00D68F"
              color2="#38BDF8"
              intensity="low"
              repeatDelay={5}
              as="h2"
              className="text-3xl font-bold sm:text-4xl text-white"
            />
            <p className="mt-4 text-muted-foreground max-w-2xl mx-auto">
              Comprehensive security checks designed for modern web stacks - React, Next.js, Supabase, Firebase, and more.
            </p>
          </div>

          <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-3">
            {features.map((f, i) => (
              <div 
                key={i} 
                className="group relative rounded-[24px] border border-border bg-card/40 p-6 backdrop-blur-sm transition-all duration-300 hover:border-primary/50 hover:shadow-[0_0_30px_-10px_rgba(0,214,143,0.3)] hover:scale-[1.02] hover:-translate-y-1"
              >
                <div className={cn("mb-4 flex h-10 w-10 items-center justify-center rounded-full", f.badgeColor)}>
                  {f.icon}
                </div>
                <h3 className="mb-2 text-lg font-bold">{f.title}</h3>
                <p className="text-sm leading-relaxed text-muted-foreground">{f.body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* HOW IT WORKS */}
      <section id="how-it-works" className="border-t border-border/40 bg-[#0A0D14]/95 py-24 relative z-10">
        <div className="container mx-auto px-6">
          <div className="mb-16 text-center">
            <GlitchText
              text="How It Works"
              variant="slice"
              color1="#38BDF8"
              color2="#00D68F"
              intensity="medium"
              repeatDelay={4}
              as="h2"
              className="text-3xl font-bold sm:text-4xl text-white"
            />
            <p className="mt-4 text-muted-foreground">
              Three simple steps to secure your application.
            </p>
          </div>

          <div className="relative mx-auto max-w-5xl">
            {/* Connecting line */}
            <div className="absolute left-[15%] right-[15%] top-12 hidden h-[2px] bg-gradient-to-r from-[#00D68F]/20 via-[#00D68F]/60 to-[#00D68F]/20 md:block" />

            <div className="grid gap-10 text-center md:grid-cols-3">
              {[
                { n: "01", icon: Link2, title: "Enter Your URL", desc: "Paste the URL of your web app. VibeSecurity automatically discovers all pages and endpoints." },
                { n: "02", icon: Scan, title: "Real-Time Scan", desc: "Our engine runs deep vulnerability checks in real-time. Watch live as findings are uncovered." },
                { n: "03", icon: FileText, title: "Get Your Report", desc: "Receive a detailed security report with severity ratings, code snippets, and fix recommendations." }
              ].map((step, i) => (
                <div key={i} className="relative z-10 flex flex-col items-center group">
                  <div className="relative mb-6 flex h-24 w-24 items-center justify-center rounded-full bg-card border border-border shadow-card transition-all duration-300 group-hover:border-primary/60 group-hover:shadow-[0_0_30px_-8px_rgba(0,214,143,0.5)]">
                    <step.icon className="h-8 w-8 text-primary transition-transform duration-300 group-hover:scale-110" />
                    <span className="absolute -top-3 -right-3 flex h-7 w-7 items-center justify-center rounded-full bg-primary text-[10px] font-bold text-primary-foreground">
                      {step.n}
                    </span>
                  </div>
                  <h3 className="mb-3 text-xl font-bold">{step.title}</h3>
                  <p className="text-sm text-muted-foreground leading-relaxed px-4">{step.desc}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* STATS */}
      <section className="border-y border-border/40 bg-[#060A0E]/95 py-16 relative z-10">
        <div className="container mx-auto px-6">
          <div className="grid grid-cols-2 gap-8 text-center md:grid-cols-4">
            <div className="group">
              <div className="mb-2 flex justify-center text-primary"><Shield className="h-6 w-6" /></div>
              <div className="text-3xl font-bold transition-all duration-300 group-hover:text-primary">10,000+</div>
              <div className="text-sm text-muted-foreground">Apps Scanned</div>
            </div>
            <div className="group">
              <div className="mb-2 flex justify-center text-primary"><Shield className="h-6 w-6" /></div>
              <div className="text-3xl font-bold transition-all duration-300 group-hover:text-primary">2.4M+</div>
              <div className="text-sm text-muted-foreground">Vulnerabilities Found</div>
            </div>
            <div className="group">
              <div className="mb-2 flex justify-center text-primary"><Shield className="h-6 w-6" /></div>
              <div className="text-3xl font-bold transition-all duration-300 group-hover:text-primary">99.9%</div>
              <div className="text-sm text-muted-foreground">Uptime</div>
            </div>
            <div className="group">
              <div className="mb-2 flex justify-center text-primary"><Shield className="h-6 w-6" /></div>
              <div className="text-3xl font-bold transition-all duration-300 group-hover:text-primary">5,000+</div>
              <div className="text-sm text-muted-foreground">Developers Trust Us</div>
            </div>
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="bg-[#0A0D14]/95 py-24 relative z-10">
        <div className="container mx-auto px-6 text-center">
          <GlitchText
            text="Ready to Secure Your App?"
            variant="rgb-split"
            color1="#00D68F"
            color2="#38BDF8"
            intensity="medium"
            repeatDelay={3}
            as="h2"
            className="text-4xl font-bold sm:text-5xl text-white"
          />
          <p className="mt-6 text-lg text-muted-foreground">
            Run your first scan in under 60 seconds. No setup required.
          </p>
          <div className="mt-10 flex justify-center">
            <NeonEdgeButton
              as={Link}
              to="/audit"
              size="lg"
              neonColor="emerald"
            >
              Start Free Scan →
            </NeonEdgeButton>
          </div>
        </div>
      </section>


      <Footer />
    </div>
  );
};

export default Index;
