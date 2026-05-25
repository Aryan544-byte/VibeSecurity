import type { CodeScanRequest, ScanResult } from "./types";

export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export async function scanUrl(url: string): Promise<ScanResult> {
  const res = await fetch(`${API_BASE}/api/v1/scan/full`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  if (!res.ok) throw new Error(`Scan failed (${res.status})`);
  return res.json();
}

export async function scanCode(payload: CodeScanRequest): Promise<ScanResult> {
  const res = await fetch(`${API_BASE}/api/v1/scan/code`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`Code scan failed (${res.status})`);
  return res.json();
}

export async function getAiStatus(): Promise<{ ai_available?: boolean } & Record<string, unknown>> {
  const res = await fetch(`${API_BASE}/api/v1/ai/status`);
  if (!res.ok) throw new Error(`Status failed (${res.status})`);
  return res.json();
}
