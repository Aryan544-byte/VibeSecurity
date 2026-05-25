import { createClient } from "@supabase/supabase-js";

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL as string;
const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY as string;

export const supabase = createClient(supabaseUrl, supabaseAnonKey);

// ─── Database Types ───────────────────────────────────────────────────────────

export interface Profile {
  id: string;
  email: string;
  plan: "pro" | "enterprise";
  plan_period: "monthly" | "yearly" | null;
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
