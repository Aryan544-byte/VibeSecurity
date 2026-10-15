import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { LogOut, LayoutDashboard, Sparkles, ArrowLeft } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { DynamicIsland, DynamicIslandState } from "@/components/ui/dynamic-island";
import { cn } from "@/lib/utils";

export function UserMenu() {
  const { user, profile, plan, isPro, signOut } = useAuth();
  const navigate = useNavigate();
  const [islandState, setIslandState] = useState<DynamicIslandState>("collapsed");

  if (!user) return null;

  const initials = (user.email ?? "U")
    .split("@")[0]
    .slice(0, 2)
    .toUpperCase();

  const planColors = {
    free: "bg-muted text-muted-foreground",
    pro: "bg-gradient-to-r from-emerald-500 to-teal-400 text-black font-extrabold",
    enterprise: "bg-gradient-to-r from-amber-500 to-orange-500 text-white font-extrabold",
  };

  const planLabel =
    profile?.plan === "enterprise"
      ? "Enterprise Plan"
      : profile?.plan === "pro"
      ? "Pro Plan"
      : "Free Plan";

  const handleSignOut = async () => {
    await signOut();
    setIslandState("collapsed");
    navigate("/");
  };

  return (
    <div className="relative h-10 w-32 flex items-center justify-end z-50">
      <div className="absolute right-0 top-0">
        <DynamicIsland
          state={islandState}
          onStateChange={setIslandState}
          className={cn(
            "border border-white/10 bg-[#0B1015]/95 shadow-2xl backdrop-blur-xl transition-colors",
            islandState === "profile" &&
              "w-[290px] border-emerald-500/30 shadow-[0_20px_50px_rgba(0,0,0,0.9),0_0_25px_rgba(0,214,143,0.15)]"
          )}
          avatarFallback={
            <div
              className={cn(
                "flex h-full w-full items-center justify-center rounded-full text-xs font-bold shadow-inner select-none",
                planColors[plan]
              )}
            >
              {initials}
            </div>
          }
          collapsedContent={
            <div
              id="user-menu-btn"
              className="flex items-center gap-1.5 py-0.5 select-none"
            >
              <span
                className={cn(
                  "rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider",
                  planColors[plan]
                )}
              >
                {plan}
              </span>
            </div>
          }
          greeting={user.email ?? "User"}
          children={
            <button
              type="button"
              onClick={() => {
                setIslandState("collapsed");
                navigate("/dashboard");
              }}
              title="Dashboard"
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium text-emerald-400 hover:text-emerald-300 hover:bg-emerald-500/10 transition-colors cursor-pointer"
            >
              <LayoutDashboard className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Dashboard</span>
            </button>
          }
          profileContent={
            <div className="flex flex-col gap-3 w-full p-1 text-white">
              {/* Profile Header */}
              <div className="flex items-center justify-between pb-3 border-b border-white/10">
                <div className="flex items-center gap-3 min-w-0">
                  <div
                    className={cn(
                      "flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-xs font-bold shadow-md",
                      planColors[plan]
                    )}
                  >
                    {initials}
                  </div>
                  <div className="min-w-0 flex flex-col">
                    <p className="text-xs font-bold text-white truncate max-w-[170px]">
                      {user.email}
                    </p>
                    <p className="flex items-center gap-1 mt-0.5 text-[11px] text-[#00D68F] font-semibold">
                      <Sparkles className="h-3 w-3 animate-pulse" />
                      {planLabel}
                    </p>
                  </div>
                </div>
              </div>

              {/* Navigation & Actions */}
              <div className="flex flex-col gap-1.5">
                <Link
                  to="/dashboard"
                  onClick={() => setIslandState("collapsed")}
                  className="flex items-center gap-2.5 rounded-full px-4 py-2 text-xs font-semibold text-neutral-200 hover:text-white hover:bg-white/10 transition-colors w-full text-left"
                >
                  <LayoutDashboard className="h-4 w-4 text-[#00D68F]" />
                  <span>Dashboard</span>
                </Link>

                {!isPro && (
                  <Link
                    to="/pricing"
                    onClick={() => setIslandState("collapsed")}
                    className="flex items-center gap-2.5 rounded-full px-4 py-2 text-xs font-semibold text-amber-400 hover:text-amber-300 hover:bg-amber-500/10 transition-colors w-full text-left"
                  >
                    <Sparkles className="h-4 w-4 text-amber-400" />
                    <span>Upgrade to Pro</span>
                  </Link>
                )}

                <button
                  type="button"
                  id="signout-btn"
                  onClick={handleSignOut}
                  className="flex items-center gap-2.5 rounded-full px-4 py-2 text-xs font-semibold text-rose-400 hover:text-rose-300 hover:bg-rose-500/10 transition-colors w-full text-left cursor-pointer"
                >
                  <LogOut className="h-4 w-4 text-rose-400" />
                  <span>Sign out</span>
                </button>
              </div>

              {/* Footer Back */}
              <div className="flex items-center justify-end pt-2 border-t border-white/10">
                <button
                  type="button"
                  onClick={() => setIslandState("expanded")}
                  className="inline-flex items-center gap-1 text-[11px] text-neutral-400 hover:text-white transition-colors py-1 px-3 rounded-full hover:bg-white/5 cursor-pointer"
                >
                  <ArrowLeft className="w-3 h-3" />
                  <span>Back</span>
                </button>
              </div>
            </div>
          }
        />
      </div>
    </div>
  );
}
