import { lazy, Suspense } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { AuthProvider, useAuth } from "@/context/AuthContext";
import { SparklesCore } from "@/components/ui/sparkles-core";
import Index from "./pages/Index.tsx";

import { ScrollToTop } from "./components/ScrollToTop.tsx";
import { StarBackground } from "./components/StarBackground.tsx";
import { GlobalPushAlert } from "./components/GlobalPushAlert.tsx";

const queryClient = new QueryClient();
const Contact = lazy(() => import("./pages/Contact"));
const Terms = lazy(() => import("./pages/Terms"));
const Pricing = lazy(() => import("./pages/Pricing"));
const Privacy = lazy(() => import("./pages/Privacy"));
const AuthCallback = lazy(() => import("./pages/AuthCallback"));
const NotFound = lazy(() => import("./pages/NotFound"));
const Audit = lazy(() => import("./pages/Audit"));
const Dashboard = lazy(() => import("./pages/Dashboard"));
const Login = lazy(() => import("./pages/Login"));
const Checkout = lazy(() => import("./pages/Checkout"));

function LoadingPage() {
  return (
    <div role="status" aria-label="Loading" className="flex min-h-screen items-center justify-center bg-background">
      <span className="h-8 w-8 animate-spin rounded-full border-2 border-primary border-t-transparent" />
    </div>
  );
}

// Protected route: redirects to login if not authenticated
function RequireAuth({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) return <LoadingPage />;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

const App = () => {
  // Enforce HTTPS in production
  if (typeof window !== "undefined" && import.meta.env.PROD) {
    const { protocol, hostname, href } = window.location;
    if (protocol === "http:" && !["localhost", "127.0.0.1", "[::1]"].includes(hostname)) {
      window.location.replace(href.replace(/^http:/, "https:"));
      return null;
    }
  }

  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <Toaster />
        <Sonner />
        <BrowserRouter>
          <ScrollToTop />
          <GlobalPushAlert />

          {/* Ambient Cyber Sparkles — EasyUI mixed shapes with repulse cursor dynamics */}
          <div className="fixed inset-0 pointer-events-none z-0 overflow-hidden">
            <SparklesCore
              id="global-sparkles-ambient"
              background="transparent"
              minSize={0.8}
              maxSize={2.4}
              particleDensity={14}
              particleShape="mixed"
              cursorMode="repulse"
              cursorRadius={150}
              className="w-full h-full"
              particleColors={["#FFFFFF", "#F8FAFC", "#E2E8F0", "#38BDF8", "#00D68F"]}
              speed={0.4}
              twinkle
              twinkleSpeed={0.8}
              interactive={true}
              opacity={0.8}
            />
          </div>

          <AuthProvider>
            <Suspense fallback={<LoadingPage />}>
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
            </Suspense>
          </AuthProvider>
        </BrowserRouter>
      </TooltipProvider>
    </QueryClientProvider>
  );
};

export default App;
