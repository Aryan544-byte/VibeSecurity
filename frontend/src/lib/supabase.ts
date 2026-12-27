import { createClient } from "@supabase/supabase-js";

const { VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY } = import.meta.env;

export const supabase = VITE_SUPABASE_URL && VITE_SUPABASE_ANON_KEY
  ? createClient(VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY)
  : null;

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
