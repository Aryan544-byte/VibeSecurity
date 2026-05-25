import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import type { Session, User } from "@supabase/supabase-js";
import { supabase, type Profile } from "@/lib/supabase";
import type { SavedScan, ScanResult, UserPlan } from "@/lib/types";

// ─── Context Shape ────────────────────────────────────────────────────────────

interface AuthContextType {
  user: User | null;
  profile: Profile | null;
  session: Session | null;
  loading: boolean;
  plan: UserPlan;
  isPro: boolean;
  isEnterprise: boolean;
  // Auth actions
  signInWithEmail: (email: string, password: string) => Promise<void>;
  signUpWithEmail: (email: string, password: string) => Promise<void>;
  signInWithGoogle: () => Promise<void>;
  signOut: () => Promise<void>;
  // Scan history (Pro+ only)
  scanHistory: SavedScan[];
  addScan: (result: ScanResult, name?: string) => Promise<void>;
  clearHistory: () => Promise<void>;
  refetchHistory: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | null>(null);

// ─── Provider ─────────────────────────────────────────────────────────────────

const MAX_PRO_SCANS = 10;

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);
  const [scanHistory, setScanHistory] = useState<SavedScan[]>([]);

  // Derived plan
  const plan: UserPlan = profile ? profile.plan : "free";
  const isPro = plan === "pro" || plan === "enterprise";
  const isEnterprise = plan === "enterprise";

  // ── Fetch profile from Supabase ──────────────────────────────────────────
  const fetchProfile = useCallback(async (uid: string) => {
    const { data, error } = await supabase
      .from("profiles")
      .select("*")
      .eq("id", uid)
      .maybeSingle();
    if (error) {
      console.error("Error fetching profile:", error.message);
      setProfile(null);
    } else {
      setProfile(data as Profile | null);
    }
  }, []);

  // ── Fetch scan history ───────────────────────────────────────────────────
  const fetchHistory = useCallback(async (uid: string, userPlan: UserPlan) => {
    if (userPlan === "free") {
      setScanHistory([]);
      return;
    }
    const query = supabase
      .from("scan_history")
      .select("*")
      .eq("user_id", uid)
      .order("created_at", { ascending: false });

    if (userPlan === "pro") {
      query.limit(MAX_PRO_SCANS);
    }

    const { data, error } = await query;
    if (error) {
      console.error("Error fetching scan history:", error.message);
    } else {
      setScanHistory(
        (data ?? []).map((row) => ({
          id: row.id,
          scan_name: row.scan_name,
          scan_result: row.scan_result as ScanResult,
          created_at: row.created_at,
        }))
      );
    }
  }, []);

  // ── Auth state listener ──────────────────────────────────────────────────
  useEffect(() => {
    let mounted = true;

    supabase.auth.getSession().then(({ data }) => {
      if (!mounted) return;
      setSession(data.session);
      setUser(data.session?.user ?? null);
      if (data.session?.user) {
        fetchProfile(data.session.user.id).finally(() => {
          if (mounted) setLoading(false);
        });
      } else {
        setLoading(false);
      }
    });

    const { data: listener } = supabase.auth.onAuthStateChange(
      (_event, sess) => {
        if (!mounted) return;
        setSession(sess);
        setUser(sess?.user ?? null);
        if (sess?.user) {
          fetchProfile(sess.user.id);
        } else {
          setProfile(null);
          setScanHistory([]);
        }
      }
    );

    return () => {
      mounted = false;
      listener.subscription.unsubscribe();
    };
  }, [fetchProfile]);

  // ── Fetch history whenever profile/plan changes ──────────────────────────
  useEffect(() => {
    if (user && profile) {
      fetchHistory(user.id, profile.plan);
    } else {
      setScanHistory([]);
    }
  }, [user, profile, fetchHistory]);

  // ── Auth actions ─────────────────────────────────────────────────────────
  const signInWithEmail = async (email: string, password: string) => {
    const { error } = await supabase.auth.signInWithPassword({
      email,
      password,
    });
    if (error) throw error;
  };

  const signUpWithEmail = async (email: string, password: string) => {
    const { error } = await supabase.auth.signUp({ email, password });
    if (error) throw error;
  };

  const signInWithGoogle = async () => {
    const { error } = await supabase.auth.signInWithOAuth({
      provider: "google",
      options: {
        redirectTo: `${window.location.origin}/auth/callback`,
      },
    });
    if (error) throw error;
  };

  const signOut = async () => {
    await supabase.auth.signOut();
  };

  // ── Scan history actions ─────────────────────────────────────────────────
  const addScan = async (result: ScanResult, name?: string) => {
    if (!user || !isPro) return;

    // For Pro: enforce max 10 by deleting the oldest first
    if (plan === "pro" && scanHistory.length >= MAX_PRO_SCANS) {
      const oldest = scanHistory[scanHistory.length - 1];
      await supabase.from("scan_history").delete().eq("id", oldest.id);
    }

    const { data, error } = await supabase
      .from("scan_history")
      .insert({
        user_id: user.id,
        scan_result: result as unknown as Record<string, unknown>,
        scan_name: name ?? result.url ?? `Scan ${new Date().toLocaleString()}`,
      })
      .select()
      .single();

    if (error) {
      console.error("Failed to save scan:", error.message);
    } else if (data) {
      setScanHistory((prev) => [
        {
          id: data.id,
          scan_name: data.scan_name,
          scan_result: data.scan_result as ScanResult,
          created_at: data.created_at,
        },
        ...prev.slice(0, plan === "pro" ? MAX_PRO_SCANS - 1 : undefined),
      ]);
    }
  };

  const clearHistory = async () => {
    if (!user) return;
    await supabase.from("scan_history").delete().eq("user_id", user.id);
    setScanHistory([]);
  };

  const refetchHistory = async () => {
    if (user && profile) await fetchHistory(user.id, profile.plan);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        profile,
        session,
        loading,
        plan,
        isPro,
        isEnterprise,
        signInWithEmail,
        signUpWithEmail,
        signInWithGoogle,
        signOut,
        scanHistory,
        addScan,
        clearHistory,
        refetchHistory,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

// ─── Hook ─────────────────────────────────────────────────────────────────────

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
