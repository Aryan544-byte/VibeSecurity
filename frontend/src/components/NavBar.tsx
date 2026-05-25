import { Link, NavLink } from "react-router-dom";
import { cn } from "@/lib/utils";
import { useAuth } from "@/context/AuthContext";
import { UserMenu } from "@/components/UserMenu";

export function NavBar() {
  const { user, loading } = useAuth();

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

        {/* Nav links */}
        <nav className="hidden md:flex items-center gap-6 text-sm font-medium">
          {[
            { to: "/", label: "Home" },
            { to: "/audit", label: "Scan" },
            { to: "/dashboard", label: "Dashboard" },
            { to: "/pricing", label: "Pricing" },
          ].map((l) => (
            <NavLink
              key={l.to}
              to={l.to}
              end={l.to === "/"}
              className={({ isActive }) =>
                cn(
                  "px-3 py-1.5 rounded-md transition-colors",
                  isActive 
                    ? "bg-[#00D68F]/10 text-[#00D68F]" 
                    : "text-[#8B8BA7] hover:text-white"
                )
              }
            >
              {l.label}
            </NavLink>
          ))}
        </nav>

        {/* Actions */}
        <div className="flex items-center gap-4">
          {!loading && (
            <>
              {user ? (
                <UserMenu />
              ) : (
                <>
                  <Link
                    to="/login"
                    className="text-sm font-medium text-[#8B8BA7] hover:text-white transition-colors"
                  >
                    Sign In
                  </Link>
                  <Link
                    to="/audit"
                    className="rounded-md bg-[#00D68F] px-4 py-2 text-sm font-bold text-[#060A0E] transition-transform hover:scale-105 hover:bg-[#00D68F]/90"
                  >
                    Start Scan
                  </Link>
                </>
              )}
            </>
          )}
        </div>
      </div>
    </header>
  );
}
