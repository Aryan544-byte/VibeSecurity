import { useState, useRef, useEffect } from "react";
import { Link, useNavigate } from "react-router-dom";
import { LogOut, LayoutDashboard, ChevronDown, Sparkles } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { cn } from "@/lib/utils";

export function UserMenu() {
  const { user, profile, plan, isPro, signOut } = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  // Close on outside click
  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, []);

  const handleSignOut = async () => {
    await signOut();
    setOpen(false);
    navigate("/");
  };

  if (!user) return null;

  const initials = (user.email ?? "U")
    .split("@")[0]
    .slice(0, 2)
    .toUpperCase();

  const planColors = {
    free: "bg-muted text-muted-foreground",
    pro: "bg-gradient-primary text-primary-foreground",
    enterprise: "bg-gradient-to-r from-amber-500 to-orange-500 text-white",
  };

  return (
    <div ref={ref} className="relative">
      <button
        id="user-menu-btn"
        onClick={() => setOpen((v) => !v)}
        className="flex items-center gap-2 rounded-xl border border-border bg-card/60 px-3 py-1.5 text-sm font-semibold transition-all hover:border-primary/60 backdrop-blur"
      >
        {/* Avatar */}
        <div
          className={cn(
            "flex h-7 w-7 items-center justify-center rounded-full text-xs font-bold",
            planColors[plan]
          )}
        >
          {initials}
        </div>
        {/* Plan badge */}
        <span
          className={cn(
            "hidden rounded-full px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider sm:inline-flex",
            planColors[plan]
          )}
        >
          {plan}
        </span>
        <ChevronDown
          className={cn(
            "h-3.5 w-3.5 text-muted-foreground transition-transform",
            open && "rotate-180"
          )}
        />
      </button>

      {/* Dropdown */}
      {open && (
        <div className="absolute right-0 top-full mt-2 w-52 rounded-2xl border border-border bg-card/95 p-1.5 shadow-xl backdrop-blur-md animate-fade-in z-50">
          {/* User info */}
          <div className="px-3 py-2 border-b border-border mb-1">
            <p className="text-xs font-semibold truncate text-foreground">
              {user.email}
            </p>
            <p className="flex items-center gap-1 mt-0.5 text-[11px] text-primary-glow font-medium">
              <Sparkles className="h-3 w-3" />
              {profile?.plan === "enterprise"
                ? "Enterprise Plan"
                : profile?.plan === "pro"
                ? "Pro Plan"
                : "Free Plan"}
            </p>
          </div>

          {!isPro && (
            <button
              onClick={() => {
                setOpen(false);
                if (window.location.pathname === "/") {
                  document.getElementById("pricing")?.scrollIntoView({ behavior: "smooth" });
                } else {
                  navigate("/");
                  setTimeout(() => {
                    document.getElementById("pricing")?.scrollIntoView({ behavior: "smooth" });
                  }, 300);
                }
              }}
              className="flex w-full items-center gap-2 rounded-xl px-3 py-2 text-sm text-primary-glow hover:bg-primary/10 transition-colors font-semibold"
            >
              <Sparkles className="h-4 w-4" />
              Upgrade to Pro
            </button>
          )}

          <Link
            to="/dashboard"
            onClick={() => setOpen(false)}
            className="flex items-center gap-2 rounded-xl px-3 py-2 text-sm text-foreground hover:bg-primary/10 transition-colors"
          >
            <LayoutDashboard className="h-4 w-4 text-primary-glow" />
            Dashboard
          </Link>

          <button
            id="signout-btn"
            onClick={handleSignOut}
            className="flex w-full items-center gap-2 rounded-md px-3 py-2 text-sm text-muted-foreground hover:bg-severity-critical/10 hover:text-severity-critical transition-colors"
          >
            <LogOut className="h-4 w-4" />
            Sign out
          </button>
        </div>
      )}
    </div>
  );
}
