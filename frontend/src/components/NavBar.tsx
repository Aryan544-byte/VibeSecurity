import { useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { Home, Shield, LayoutDashboard, Tag, LogIn } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { UserMenu } from "@/components/UserMenu";
import { LoginModal } from "@/components/LoginModal";
import { Breadcrumb } from "@/components/ui/breadcrumb";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";

export function NavBar() {
  const { user } = useAuth();
  const [loginModalOpen, setLoginModalOpen] = useState(false);
  const location = useLocation();
  const pathname = location.pathname;

  // Only Home / Scan / Dashboard / Pricing — no Log In in the breadcrumb nav
  const navItems = [
    { label: "Home", to: "/", icon: <Home className="size-3.5" />, isActive: pathname === "/" },
    { label: "Scan", to: "/audit", icon: <Shield className="size-3.5" />, isActive: pathname.startsWith("/audit") },
    { label: "Dashboard", to: "/dashboard", icon: <LayoutDashboard className="size-3.5" />, isActive: pathname.startsWith("/dashboard") },
    { label: "Pricing", to: "/pricing", icon: <Tag className="size-3.5" />, isActive: pathname.startsWith("/pricing") },
  ];

  return (
    <>
      <header className="sticky top-0 z-40 bg-[#060A0E]/95 backdrop-blur-md border-b border-white/10">
        <div className="container flex h-16 items-center justify-between px-3 sm:px-6 mx-auto">
          {/* Logo */}
          <Link to="/" className="flex items-center gap-2 shrink-0">
            <div className="flex h-8 w-8 items-center justify-center overflow-hidden rounded-lg">
              <img src="/logo.png" alt="VibeSecurity Logo" className="h-full w-full object-cover" />
            </div>
            <span className="text-base sm:text-lg font-bold text-white tracking-tight">
              VibeSecurity
            </span>
          </Link>

          {/* Navigation Panel — Home / Scan / Dashboard / Pricing only */}
          <div className="hidden md:flex items-center rounded-full border border-white/10 bg-[#0C1219]/80 px-3 py-1 shadow-inner backdrop-blur-md">
            <Breadcrumb
              items={navItems}
              separator="slash"
              as={Link}
            />
          </div>

          {/* Actions */}
          <div className="flex items-center gap-2 sm:gap-3 shrink-0">
            {user ? (
              <UserMenu />
            ) : (
              <>
                <button
                  id="nav-login-btn"
                  type="button"
                  onClick={() => setLoginModalOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 sm:px-5 sm:py-2 text-xs sm:text-sm font-bold text-white bg-emerald-500/15 border border-emerald-500/40 hover:bg-emerald-500/25 transition-all cursor-pointer shadow-[0_0_15px_rgba(0,214,143,0.2)]"
                >
                  <LogIn className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Log In</span>
                </button>
                <NeonEdgeButton
                  as={Link}
                  to="/audit"
                  size="sm"
                  neonColor="emerald"
                >
                  Start Scan
                </NeonEdgeButton>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Login Modal — rendered OUTSIDE header so it's not clipped by header's stacking context */}
      <LoginModal
        isOpen={loginModalOpen}
        onClose={() => setLoginModalOpen(false)}
      />
    </>
  );
}
