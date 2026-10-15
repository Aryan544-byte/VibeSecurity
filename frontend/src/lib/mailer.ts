export interface SendEmailAlertParams {
  to_email?: string;
  threat?: string;
  repo?: string;
  committer?: string;
  branch?: string;
  is_malicious?: boolean;
}

export async function sendEmailAlert(params: SendEmailAlertParams): Promise<{ success: boolean; id?: string; error?: string }> {
  try {
    const res = await fetch("/api/alerts/send-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        to_email: params.to_email || "aryansingh23333@gmail.com",
        threat: params.threat,
        repo: params.repo || "Aryan544-byte/VibeSecurity",
        committer: params.committer || "unknown_user",
        branch: params.branch || "main",
        is_malicious: params.is_malicious !== false,
      }),
    });
    if (res.ok) {
      const data = await res.json();
      return { success: true, id: data.id };
    } else {
      const err = await res.text();
      return { success: false, error: err };
    }
  } catch (e: any) {
    return { success: false, error: e.message };
  }
}
