import type { CodeScanRequest, ScanResult } from "./types";
import { supabase } from "./supabase";

export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export async function getAuthHeader(): Promise<Record<string, string>> {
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

export async function downloadReport(result: ScanResult): Promise<void> {
  const res = await fetch(`${API_BASE}/api/v1/reports/pdf`, {
    method: "POST",
    headers: await getAuthHeader(),
    body: JSON.stringify(result),
  });
  if (!res.ok) throw new Error(`Report failed (${res.status})`);
  const url = URL.createObjectURL(await res.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = `vibesecurity_report_${result.scan_id.slice(0, 8)}.pdf`;
  link.click();
  URL.revokeObjectURL(url);
}

export async function scanRepo(repo: string): Promise<ScanResult> {
  const res = await fetch(`${API_BASE}/api/v1/scan/repo`, {
    method: "POST",
    headers: await getAuthHeader(),
    body: JSON.stringify({ repo }),
  });
  if (res.status === 429) throw new Error("RATE_LIMIT_EXCEEDED");
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    throw new Error(body?.detail ?? `Repository scan failed (${res.status})`);
  }
  return res.json();
}

export interface OwnershipChallenge {
  host: string;
  file_path: string;
  file_content: string;
  meta_tag: string;
  dns_name: string | null;
}

async function ownership<T>(action: "challenge" | "check", url: string): Promise<T> {
  const res = await fetch(`${API_BASE}/api/v1/ownership/${action}`, {
    method: "POST",
    headers: await getAuthHeader(),
    body: JSON.stringify({ url }),
  });
  if (res.status === 401) throw new Error("Sign in to verify your site");
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    throw new Error(body?.detail ?? `Verification failed (${res.status})`);
  }
  return res.json();
}

export const getOwnershipChallenge = (url: string) => ownership<OwnershipChallenge>("challenge", url);
export const checkOwnership = (url: string) => ownership<{ verified: boolean }>("check", url);
