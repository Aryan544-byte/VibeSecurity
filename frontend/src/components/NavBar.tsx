import { useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { Home, Shield, LayoutDashboard, Tag } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { UserMenu } from "@/components/UserMenu";
import { LoginModal } from "@/components/LoginModal";
import { Breadcrumb } from "@/components/ui/breadcrumb";
import { NeonEdgeButton } from "@/components/ui/neon-edge-button";

export function NavBar() {
  const { user, loading } = useAuth();
  const [loginModalOpen, setLoginModalOpen] = useState(false);
  const location = useLocation();
  const pathname = location.pathname;

  const navItems = [
    { label: "Home", to: "/", icon: <Home className="size-3.5" />, isActive: pathname === "/" },
    { label: "Scan", to: "/audit", icon: <Shield className="size-3.5" />, isActive: pathname.startsWith("/audit") },
    { label: "Dashboard", to: "/dashboard", icon: <LayoutDashboard className="size-3.5" />, isActive: pathname.startsWith("/dashboard") },
    { label: "Pricing", to: "/pricing", icon: <Tag className="size-3.5" />, isActive: pathname.startsWith("/pricing") },
  ];

  return (
    <header className="sticky top-0 z-50 bg-[#060A0E] border-b border-border/10">
      <div className="container flex h-16 items-center justify-between px-6 mx-auto">
        {/* Logo */}
        <Link to="/" className="flex items-center gap-2">
          <div className="flex h-8 w-8 items-center justify-center overflow-hidden rounded-lg">
            <img src="/logo.png" alt="VibeSecurity Logo" className="h-full w-full object-cover" />
          </div>
          <span className="text-lg font-bold text-white">
            VibeSecurity
          </span>
        </Link>

        {/* Navigation Panel with EasyUI Breadcrumb */}
        <div className="hidden md:flex items-center rounded-full border border-white/10 bg-[#0C1219]/80 px-3 py-1 shadow-inner backdrop-blur-md">
          <Breadcrumb
            items={navItems}
            separator="slash"
            as={Link}
          />
        </div>

        {/* Actions */}
        <div className="flex items-center gap-3">
          {!loading && (
            <>
              {user ? (
                <UserMenu />
              ) : (
                <>
                  <button
                    id="nav-login-btn"
                    type="button"
                    onClick={() => setLoginModalOpen(true)}
                    className="rounded-full px-4 py-2 text-sm font-medium text-[#8B8BA7] hover:text-white hover:bg-white/5 transition-colors cursor-pointer"
                  >
                    Sign In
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
            </>
          )}
        </div>
      </div>

      {/* EasyUI Login Modal */}
      <LoginModal
        isOpen={loginModalOpen}
        onClose={() => setLoginModalOpen(false)}
      />
    </header>
  );
}
