import { API_BASE, getAuthHeader } from "./api";

export interface SendEmailAlertParams {
  threat?: string;
  repo?: string;
  committer?: string;
  branch?: string;
  is_malicious?: boolean;
}

// The backend sends alerts to the signed-in user's own address.
export async function sendEmailAlert(
  params: SendEmailAlertParams,
): Promise<{ success: boolean; id?: string; recipient?: string; error?: string }> {
  try {
    const res = await fetch(`${API_BASE}/api/v1/alerts/send-email`, {
      method: "POST",
      headers: await getAuthHeader(),
      body: JSON.stringify(params),
    });
    if (!res.ok) return { success: false, error: await res.text() };
    const data = await res.json();
    return { success: true, id: data.id, recipient: data.recipient };
  } catch (e) {
    return { success: false, error: e instanceof Error ? e.message : String(e) };
  }
}
