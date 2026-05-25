import { useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { supabase } from "@/lib/supabase";
import { Loader2 } from "lucide-react";

/**
 * This page handles the OAuth callback redirect from Supabase (e.g. after Google login).
 * Supabase automatically exchanges the code in the URL for a session.
 * We just need to wait for the session to be set, then redirect.
 */
export default function AuthCallback() {
  const navigate = useNavigate();

  useEffect(() => {
    // Supabase handles the token exchange automatically via onAuthStateChange.
    // We just poll for the session and redirect once it's available.
    const check = async () => {
      const { data } = await supabase.auth.getSession();
      if (data.session) {
        // Check if they were upgrading a plan
        const pendingPlan = sessionStorage.getItem("pending_plan");
        const pendingPeriod = sessionStorage.getItem("pending_period") ?? "monthly";
        if (pendingPlan) {
          sessionStorage.removeItem("pending_plan");
          sessionStorage.removeItem("pending_period");
          navigate(`/checkout?plan=${pendingPlan}&period=${pendingPeriod}`, { replace: true });
        } else {
          navigate("/dashboard", { replace: true });
        }
      } else {
        // Retry after a short delay
        setTimeout(check, 500);
      }
    };
    check();
  }, [navigate]);

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#060A0E] font-sans">
      <div className="flex flex-col items-center gap-4 text-center animate-fade-in-up">
        <div className="mb-2 flex h-14 w-14 items-center justify-center rounded-2xl bg-[#00D68F]/10">
          <Loader2 className="h-6 w-6 animate-spin text-[#00D68F]" />
        </div>
        
        <h1 className="text-xl font-bold tracking-tight text-white">
          Completing sign in
        </h1>
        
        <p className="text-sm text-[#8B8BA7]">
          You'll be redirected to your dashboard in a moment.
        </p>

        <p className="mt-2 text-[10px] text-[#8B8BA7]/60">
          Auth requires Supabase to be connected for full functionality.
        </p>
      </div>
    </div>
  );
}
