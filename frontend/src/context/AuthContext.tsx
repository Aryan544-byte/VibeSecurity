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
import { API_BASE } from "@/lib/api";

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

  // ── Fetch profile from Supabase via Backend API ──────────────────────────────────────────
  const fetchProfile = useCallback(async (uid: string) => {
    const { data: sessionData } = await supabase.auth.getSession();
    const token = sessionData?.session?.access_token;
    if (!token) return;

    try {
      const res = await fetch(`${API_BASE}/api/v1/db/profiles?id=eq.${uid}&select=*`, {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/vnd.pgrst.object+json"
        }
      });
      if (!res.ok) throw new Error(await res.text());
      const data = await res.json();
      setProfile(data as Profile | null);
    } catch (error) {
      console.error("Error fetching profile:", error instanceof Error ? error.message : error);
      setProfile(null);
    }
  }, []);

  // ── Fetch scan history via Backend API ───────────────────────────────────────────────────
  const fetchHistory = useCallback(async (uid: string, userPlan: UserPlan) => {
    if (userPlan === "free") {
      setScanHistory([]);
      return;
    }

    const { data: sessionData } = await supabase.auth.getSession();
    const token = sessionData?.session?.access_token;
    if (!token) return;

    let url = `${API_BASE}/api/v1/db/scan_history?user_id=eq.${uid}&select=*&order=created_at.desc`;
    if (userPlan === "pro") {
      url += `&limit=${MAX_PRO_SCANS}`;
    }

    try {
      const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error(await res.text());
      const data = await res.json();
      setScanHistory(
        ((data ?? []) as SavedScan[]).map((row) => ({
          id: row.id,
          scan_name: row.scan_name,
          scan_result: row.scan_result,
          created_at: row.created_at,
        }))
      );
    } catch (error) {
      console.error("Error fetching scan history:", error instanceof Error ? error.message : error);
    }
  }, []);

  // ── Auth state listener ──────────────────────────────────────────────────
  useEffect(() => {
    if (!supabase) {
      setLoading(false);
      return;
    }
    let mounted = true;

    // Safety fallback: never keep auth in loading state for more than 1 second
    const timeoutId = setTimeout(() => {
      if (mounted) setLoading(false);
    }, 1000);

    supabase.auth
      .getSession()
      .then(({ data }) => {
        if (!mounted) return;
        clearTimeout(timeoutId);
        setSession(data.session);
        setUser(data.session?.user ?? null);
        if (data.session?.user) {
          fetchProfile(data.session.user.id).finally(() => {
            if (mounted) setLoading(false);
          });
        } else {
          setLoading(false);
        }
      })
      .catch(() => {
        if (mounted) {
          clearTimeout(timeoutId);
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
    if (!supabase) throw new Error("Sign-in requires Supabase configuration in frontend/.env.local.");
    const { error } = await supabase.auth.signInWithPassword({
      email,
      password,
    });
    if (error) throw error;
  };

  const signUpWithEmail = async (email: string, password: string) => {
    if (!supabase) throw new Error("Sign-in requires Supabase configuration in frontend/.env.local.");
    const { error } = await supabase.auth.signUp({ email, password });
    if (error) throw error;
  };

  const signInWithGoogle = async () => {
    if (!supabase) throw new Error("Sign-in requires Supabase configuration in frontend/.env.local.");
    const { error } = await supabase.auth.signInWithOAuth({
      provider: "google",
      options: {
        redirectTo: `${window.location.origin}/auth/callback`,
      },
    });
    if (error) throw error;
  };

  const signOut = async () => {
    await supabase?.auth.signOut();
  };

  // ── Scan history actions via Backend API ─────────────────────────────────────────────────
  const addScan = async (result: ScanResult, name?: string) => {
    if (!user || !isPro) return;

    const { data: sessionData } = await supabase.auth.getSession();
    const token = sessionData?.session?.access_token;
    if (!token) return;

    // For Pro: enforce max 10 by deleting the oldest first
    if (plan === "pro" && scanHistory.length >= MAX_PRO_SCANS) {
      const oldest = scanHistory[scanHistory.length - 1];
      await fetch(`${API_BASE}/api/v1/db/scan_history?id=eq.${oldest.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
    }

    const payload = {
      user_id: user.id,
      scan_result: result as unknown as Record<string, unknown>,
      scan_name: name ?? result.url ?? `Scan ${new Date().toLocaleString()}`,
    };

    try {
      const res = await fetch(`${API_BASE}/api/v1/db/scan_history`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          Prefer: "return=representation"
        },
        body: JSON.stringify(payload)
      });
      if (!res.ok) throw new Error(await res.text());
      const dataArr = await res.json();
      const data = dataArr[0];
      if (data) {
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
    } catch (error) {
      console.error("Failed to save scan:", error instanceof Error ? error.message : error);
    }
  };

  const clearHistory = async () => {
    if (!user) return;
    const { data: sessionData } = await supabase.auth.getSession();
    const token = sessionData?.session?.access_token;
    if (!token) return;

    await fetch(`${API_BASE}/api/v1/db/scan_history?user_id=eq.${user.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
    });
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

// The hook lives with its provider; this only affects hot reload
// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
