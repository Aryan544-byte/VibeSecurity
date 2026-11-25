import { createClient } from "@supabase/supabase-js";

const supabaseUrl =
  (import.meta.env.VITE_SUPABASE_URL as string) ||
  "https://odqoobyxovzqzxhevnaq.supabase.co";
const supabaseAnonKey =
  (import.meta.env.VITE_SUPABASE_ANON_KEY as string) ||
  "sb_publishable_RvzfDniw_RHlWszb-Con3w_ujbl6e_M";

export const supabase = createClient(supabaseUrl, supabaseAnonKey);

// ─── Database Types ───────────────────────────────────────────────────────────

export interface Profile {
  id: string;
  email: string;
  plan: "free" | "pro" | "enterprise";
  plan_period: "monthly" | "yearly" | "1week" | null;
  stripe_customer_id: string | null;
  stripe_subscription_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanHistoryRow {
  id: string;
  user_id: string;
  scan_result: unknown;
  scan_name: string | null;
  created_at: string;
}
