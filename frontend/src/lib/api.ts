import type { CodeScanRequest, ScanResult } from "./types";
import { supabase } from "./supabase";

export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export async function getAuthHeader(): Promise<Record<string, string>> {
  if (!supabase) return { "Content-Type": "application/json" };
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

export async function scanRepo(repo: string, aiReview = false): Promise<ScanResult> {
  const res = await fetch(`${API_BASE}/api/v1/scan/repo`, {
    method: "POST",
    headers: await getAuthHeader(),
    body: JSON.stringify({ repo, ai_review: aiReview }),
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

// What to tell the user about the dependency lookup of a repository scan
export function describeDependencyCheck(result: ScanResult): string {
  const checked = result.dependencies_checked ?? 0;
  const unchecked = result.dependencies_unchecked ?? 0;
  const unreadable = result.manifests_unreadable ?? 0;
  const exploitedNote = result.exploited_list_available === false
    ? " The list of actively exploited flaws was unavailable."
    : "";
  switch (result.dependency_check) {
    case "failed":
      return "⚠️ Dependencies were NOT checked: the vulnerability database could not be reached.";
    case "none":
      return "No dependency files with exact versions were found.";
    case "partial":
      return `⚠️ Checked ${checked} dependencies. ${unchecked} had no exact version and ${unreadable} dependency files were not read; commit a lockfile for full coverage.${exploitedNote}`;
    case "ok":
      return `Checked ${checked} dependencies against OSV.${exploitedNote}`;
    default:
      return "";
  }
}

// What happened to the AI review, if one was asked for
export function describeAiReview(status: ScanResult["ai_review"]): string {
  switch (status) {
    case "ok":
      return "🤖 AI review done. Its findings are marked [Suspected]: check them before acting.";
    case "nothing_to_review":
      return "🤖 AI review: no risky code was found to send.";
    case "rate_limited":
      return "⚠️ AI review did NOT run: the usage limit was reached. Try again later.";
    case "sign_in_required":
      return "⚠️ AI review did NOT run: sign in to use it.";
    case "unavailable":
    case "failed":
      return "⚠️ AI review did NOT run: the AI service was not available.";
    default:
      return "";
  }
}
