import os
import json
import urllib.request
from html import escape
from utils.logger import get_logger

try:
    import httpx
except ImportError:
    httpx = None

logger = get_logger(__name__)

async def send_resend_email(
    to_email: str = None,
    subject: str = None,
    html: str = None,
    threat: str = None,
    repo: str = "your repository",
    committer: str = "unknown_user",
    branch: str = "main",
    is_malicious: bool = True
):
    # No defaults in code: secrets and addresses come from the environment
    recipient = to_email or os.getenv("ALERT_RECIPIENT_EMAIL")
    api_key = os.getenv("RESEND_API_KEY")

    if not api_key or not recipient:
        logger.warning("RESEND_API_KEY or recipient is not set.")
        return {"success": False, "error": "Email is not configured"}

    # Subjects are plain text; the HTML body gets escaped values
    subject_repo = " ".join(repo.split())
    safe_repo, safe_committer, safe_branch = escape(repo), escape(committer), escape(branch)
    safe_threat = escape(threat) if threat else None

    if is_malicious:
        email_subject = subject or f"🚨 [CRITICAL ALERT] Malicious Push Blocked on {subject_repo}"
        email_html = html or f"""
        <div style="background-color: #0B0F15; color: #FFFFFF; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; padding: 32px 24px; border-radius: 16px; border: 1px solid #EF4444; max-width: 600px; margin: 0 auto;">
          <div style="margin-bottom: 20px;">
            <span style="background-color: rgba(239, 68, 68, 0.2); border: 1px solid #EF4444; border-radius: 10px; padding: 8px 14px; font-weight: bold; color: #EF4444; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; display: inline-block;">
              🚨 Intrusion Intercepted & Blocked
            </span>
          </div>
          
          <h1 style="color: #FFFFFF; font-size: 22px; font-weight: 800; margin: 0 0 8px 0; letter-spacing: -0.02em;">
            Malicious Code Push Stopped at Git Gate
          </h1>
          <p style="color: #9CA3AF; font-size: 14px; margin: 0 0 24px 0; line-height: 1.5;">
            VibeSecurity Continuous Defense Shield intercepted an unauthorized code push into your locked repository.
          </p>

          <div style="background-color: #121824; border: 1px solid rgba(255,255,255,0.1); border-radius: 12px; padding: 20px; margin-bottom: 24px;">
            <table style="width: 100%; border-collapse: collapse; font-size: 13px;">
              <tr>
                <td style="color: #9CA3AF; padding: 8px 0; width: 140px; font-weight: 600;">Repository:</td>
                <td style="color: #60A5FA; font-family: monospace; font-weight: 700; padding: 8px 0;">{safe_repo}</td>
              </tr>
              <tr>
                <td style="color: #9CA3AF; padding: 8px 0; font-weight: 600;">Branch / Actor:</td>
                <td style="color: #F3F4F6; font-family: monospace; padding: 8px 0;">{safe_branch} · {safe_committer}</td>
              </tr>
              <tr>
                <td style="color: #9CA3AF; padding: 8px 0; font-weight: 600;">Detected Threat:</td>
                <td style="color: #F87171; font-weight: 700; padding: 8px 0;">{safe_threat or 'CWE-78: Remote Code Execution backdoor attempt'}</td>
              </tr>
              <tr>
                <td style="color: #9CA3AF; padding: 8px 0; font-weight: 600;">Gate Action:</td>
                <td style="color: #34D399; font-weight: 700; padding: 8px 0;">✅ PUSH ABORTED (Exit 1) — Repository Protected</td>
              </tr>
            </table>
          </div>

          <div style="text-align: center; margin-top: 28px;">
            <a href="https://vibe-security.vercel.app/dashboard" style="background-color: #EF4444; color: #FFFFFF; font-weight: 700; font-size: 14px; text-decoration: none; padding: 12px 28px; border-radius: 8px; display: inline-block;">
              Open Security Dashboard
            </a>
          </div>

          <p style="color: #4B5563; font-size: 11px; text-align: center; margin-top: 24px; margin-bottom: 0;">
            VibeSecurity CI/CD Continuous Protection · Real-Time Intrusion Alert System
          </p>
        </div>
        """
    else:
        email_subject = subject or f"✅ [VERIFIED] Clean Push to {subject_repo}"
        email_html = html or f"""
        <div style="background-color: #0B0F15; color: #FFFFFF; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; padding: 32px 24px; border-radius: 16px; border: 1px solid #10B981; max-width: 600px; margin: 0 auto;">
          <div style="margin-bottom: 20px;">
            <span style="background-color: rgba(16, 185, 129, 0.2); border: 1px solid #10B981; border-radius: 10px; padding: 8px 14px; font-weight: bold; color: #10B981; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; display: inline-block;">
              ✅ Clean Push Verified
            </span>
          </div>
          
          <h1 style="color: #FFFFFF; font-size: 22px; font-weight: 800; margin: 0 0 8px 0;">
            Code Push Accepted (0 Vulnerabilities)
          </h1>
          <p style="color: #9CA3AF; font-size: 14px; margin: 0 0 24px 0; line-height: 1.5;">
            {safe_committer} pushed to {safe_repo} ({safe_branch}). VibeSecurity scanned all modified files — 0 vulnerabilities detected.
          </p>

          <div style="background-color: #121824; border: 1px solid rgba(255,255,255,0.1); border-radius: 12px; padding: 20px; margin-bottom: 24px;">
            <p style="color: #34D399; font-weight: 600; margin: 0;">Status: Merge Allowed & Production Safe</p>
          </div>
        </div>
        """

    payload = {
        "from": "VibeSecurity <onboarding@resend.dev>",
        "to": [recipient],
        "subject": email_subject,
        "html": email_html
    }

    if httpx:
        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                resp = await client.post(
                    "https://api.resend.com/emails",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json"
                    },
                    json=payload
                )
                if resp.status_code in [200, 201]:
                    data = resp.json()
                    logger.info(f"Resend email dispatched successfully: {data.get('id')}")
                    return {"success": True, "id": data.get("id"), "recipient": recipient}
                else:
                    logger.error(f"Resend email error {resp.status_code}: {resp.text}")
                    return {"success": False, "error": resp.text, "status_code": resp.status_code}
            except Exception as e:
                logger.error(f"Failed to send email via Resend: {e}")
                return {"success": False, "error": str(e)}
    else:
        try:
            req = urllib.request.Request(
                "https://api.resend.com/emails",
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                    "User-Agent": "VibeSecurity/1.0"
                }
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                logger.info(f"Resend email dispatched successfully via urllib: {data.get('id')}")
                return {"success": True, "id": data.get("id"), "recipient": recipient}
        except Exception as e:
            logger.error(f"Failed to send email via urllib: {e}")
            return {"success": False, "error": str(e)}

