import type { CodeScanRequest, ScanResult } from "./types";
import { supabase } from "./supabase";

export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

async function getAuthHeader(): Promise<Record<string, string>> {
  const { data } = await supabase.auth.getSession();
  const token = data.session?.access_token;
  if (token) {
    return {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${token}`
    };
  }
  return { "Content-Type": "application/json" };
}

export async function scanUrl(url: string): Promise<ScanResult> {
  const headers = await getAuthHeader();
  const res = await fetch(`${API_BASE}/api/v1/scan/full`, {
    method: "POST",
    headers,
    body: JSON.stringify({ url }),
  });
  if (res.status === 429) {
    throw new Error("RATE_LIMIT_EXCEEDED");
  }
  if (!res.ok) throw new Error(`Scan failed (${res.status})`);
  return res.json();
}

export async function scanCode(payload: CodeScanRequest): Promise<ScanResult> {
  const headers = await getAuthHeader();
  const res = await fetch(`${API_BASE}/api/v1/scan/code`, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });
  if (res.status === 429) {
    throw new Error("RATE_LIMIT_EXCEEDED");
  }
  if (!res.ok) throw new Error(`Code scan failed (${res.status})`);
  return res.json();
}

export async function getAiStatus(): Promise<{ ai_available?: boolean } & Record<string, unknown>> {
  const res = await fetch(`${API_BASE}/api/v1/ai/status`);
  if (!res.ok) throw new Error(`Status failed (${res.status})`);
  return res.json();
}
