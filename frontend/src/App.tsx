import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { AuthProvider, useAuth } from "@/context/AuthContext";
import { SparklesCore } from "@/components/ui/sparkles-core";
import Index from "./pages/Index.tsx";
import Audit from "./pages/Audit.tsx";
import Dashboard from "./pages/Dashboard.tsx";
import Login from "./pages/Login.tsx";
import Checkout from "./pages/Checkout.tsx";
import AuthCallback from "./pages/AuthCallback.tsx";
import NotFound from "./pages/NotFound.tsx";
import Pricing from "./pages/Pricing.tsx";

import Privacy from "./pages/Privacy.tsx";
import Terms from "./pages/Terms.tsx";
import Contact from "./pages/Contact.tsx";
import { ScrollToTop } from "./components/ScrollToTop.tsx";
import { StarBackground } from "./components/StarBackground.tsx";

const queryClient = new QueryClient();

// Protected route: redirects to login if not authenticated
function RequireAuth({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background">
        <span className="h-8 w-8 animate-spin rounded-full border-2 border-primary border-t-transparent" />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

const App = () => {
  // Enforce HTTPS in production
  if (typeof window !== "undefined" && import.meta.env.PROD) {
    if (window.location.protocol === "http:") {
      window.location.href = window.location.href.replace(/^http:/, "https:");
    }
  }

  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <Toaster />
        <Sonner />
        <BrowserRouter>
          <ScrollToTop />

          {/* Global Star Field — vivid twinkling stars visible on every page */}
          <StarBackground />

          {/* Ambient Cyber Sparkles — EasyUI mixed shapes & attract cursor dynamics */}
          <div className="fixed inset-0 pointer-events-none z-[1] overflow-hidden">
            <SparklesCore
              id="global-sparkles-ambient"
              background="transparent"
              minSize={0.8}
              maxSize={2.8}
              particleDensity={110}
              particleShape="mixed"
              cursorMode="attract"
              cursorRadius={180}
              className="w-full h-full"
              particleColors={["#FFFFFF", "#F8FAFC", "#E2E8F0", "#38BDF8", "#00D68F"]}
              speed={0.6}
              twinkle
              twinkleSpeed={1.2}
              interactive={true}
              opacity={0.85}
            />
          </div>

          <AuthProvider>
            <Routes>
              <Route path="/" element={<Index />} />
              <Route path="/audit" element={<Audit />} />
              <Route path="/login" element={<Login />} />
              <Route path="/signup" element={<Login />} />
              <Route path="/checkout" element={<Checkout />} />
              <Route path="/auth/callback" element={<AuthCallback />} />
              <Route path="/auth-callback" element={<AuthCallback />} />
              <Route path="/pricing" element={<Pricing />} />
              <Route path="/privacy" element={<Privacy />} />
              <Route path="/terms" element={<Terms />} />
              <Route path="/contact" element={<Contact />} />
              <Route
                path="/dashboard"
                element={
                  <RequireAuth>
                    <Dashboard />
                  </RequireAuth>
                }
              />
              {/* ADD ALL CUSTOM ROUTES ABOVE THE CATCH-ALL "*" ROUTE */}
              <Route path="*" element={<NotFound />} />
            </Routes>
          </AuthProvider>
        </BrowserRouter>
      </TooltipProvider>
    </QueryClientProvider>
  );
};

export default App;
