import re
from typing import List, Dict, Any


SECRET_PATTERNS = [
    {
        "id": "openai_secret_key",
        "name": "OpenAI API Key",
        "pattern": r'(?<![A-Za-z0-9_-])sk-(?=[a-zA-Z0-9]*[A-Za-z])(?=[a-zA-Z0-9]*\d)[a-zA-Z0-9]{20,60}(?![A-Za-z0-9_-])',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "OpenAI secret key found in public JS bundle. Pattern: sk-***",
        "business": "If active, an exposed key may allow unauthorized usage billed to your account. Rotate this key immediately at platform.openai.com.",
    },
    {
        "id": "openai_project_key",
        "name": "OpenAI Project Key",
        "pattern": r'sk-proj-[a-zA-Z0-9\-_]{20,100}',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "OpenAI project-scoped key found in public JS bundle.",
        "business": "Same risk as a master OpenAI key. Attackers can generate unlimited AI calls billed to you.",
    },
    {
        "id": "stripe_secret_key",
        "name": "Stripe Secret Key",
        "pattern": r'sk_live_[a-zA-Z0-9]{20,60}',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "Stripe live secret key detected in client-side bundle. Never expose sk_live_ keys.",
        "business": "An attacker can use this key to create charges, issue refunds to themselves, or access all your customer payment data. Rotate immediately at dashboard.stripe.com.",
    },
    {
        "id": "stripe_restricted_key",
        "name": "Stripe Restricted Key",
        "pattern": r'rk_live_[a-zA-Z0-9]{20,60}',
        "severity": "high",
        "category": "Exposed API Key",
        "technical": "Stripe restricted live key found in bundle.",
        "business": "Depending on permissions, attackers may access payment data or perform restricted operations.",
    },
    {
        "id": "aws_access_key",
        "name": "AWS Access Key ID",
        "pattern": r'AKIA[0-9A-Z]{16}',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "AWS Access Key ID found in public JS bundle.",
        "business": "With an AWS key, attackers can spin up servers, access S3 buckets with user data, send bulk emails, or run up thousands of dollars in cloud charges. Check AWS CloudTrail immediately.",
    },
    {
        "id": "aws_secret_key",
        "name": "AWS Secret Access Key",
        "pattern": r'(?i)aws.{0,20}[\'"][0-9a-zA-Z/+]{40}[\'"]',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "AWS secret access key pattern detected in bundle.",
        "business": "Full AWS account access possible. Immediate rotation required via AWS IAM console.",
    },
    {
        "id": "sendgrid_key",
        "name": "SendGrid API Key",
        "pattern": r'SG\.[a-zA-Z0-9\-_]{22,60}\.[a-zA-Z0-9\-_]{30,60}',
        "severity": "high",
        "category": "Exposed API Key",
        "technical": "SendGrid API key found in client-side code.",
        "business": "Attackers can send unlimited emails from your domain — spam campaigns, phishing, or exhausting your email quota. Your domain reputation will be damaged.",
    },
    {
        "id": "firebase_api_key",
        "name": "Firebase API Key",
        "pattern": r'AIza[0-9A-Za-z\-_]{35}',
        "severity": "medium",
        "category": "Exposed API Key",
        "technical": "Firebase API key found in bundle. Note: Firebase API keys are designed to be public, but combined with misconfigured security rules this becomes critical.",
        "business": "Alone this is low risk. But if your Firebase security rules are open (allow read: if true), this key lets anyone read all your data. Check your security rules.",
    },
    {
        "id": "google_oauth_secret",
        "name": "Google OAuth Client Secret",
        "pattern": r'GOCSPX-[a-zA-Z0-9\-_]{28,60}',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "Google OAuth client secret found in client-side bundle.",
        "business": "Attackers can impersonate your application in OAuth flows and potentially hijack user accounts.",
    },
    {
        "id": "github_token",
        "name": "GitHub Personal Access Token",
        "pattern": r'ghp_[a-zA-Z0-9]{36}',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "GitHub PAT detected in bundle.",
        "business": "Attackers can read your private repositories, steal source code, or push malicious code to your repos.",
    },
    {
        "id": "github_oauth_token",
        "name": "GitHub OAuth Token",
        "pattern": r'gho_[a-zA-Z0-9]{36}',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "GitHub OAuth token found in client-side code.",
        "business": "Same risk as a personal access token — full repo access for whatever scopes this token has.",
    },
    {
        "id": "anthropic_key",
        "name": "Anthropic API Key",
        "pattern": r'sk-ant-[a-zA-Z0-9\-_]{40,100}',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "Anthropic Claude API key found in bundle.",
        "business": "Attackers can use Claude at your expense. API calls are billed per token — abuse can generate significant charges.",
    },
    {
        "id": "framework_public_secret",
        "name": "Framework Public Secret Variable",
        "pattern": r'(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|PWD|API)[A-Z_]*["\s]*[:=]["\s]*[a-zA-Z0-9\-_\.]{10,}',
        "severity": "critical",
        "category": "Misconfigured Environment Variable",
        "technical": "A secret/key/token is prefixed with NEXT_PUBLIC_, VITE_, or REACT_APP_, making it visible in the compiled JS bundle.",
        "business": "These prefixes tell the bundler to embed the variable into the frontend code that every user downloads. Any secret here is publicly exposed. Move this to a server-side API route.",
    },
    {
        "id": "jwt_secret",
        "name": "Hardcoded JWT Secret",
        "pattern": r'(?i)jwt[_\s-]*secret["\s]*[:=]["\s]*[a-zA-Z0-9\-_\.]{8,}',
        "severity": "critical",
        "category": "Hardcoded Secret",
        "technical": "JWT signing secret found hardcoded in client-side code.",
        "business": "Anyone with this secret can forge authentication tokens and log in as any user, including admins.",
    },
    {
        "id": "supabase_service_key",
        "name": "Supabase Service Role Key",
        "pattern": r'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+',
        "severity": "critical",
        "category": "Exposed Credential",
        "technical": "A JWT token (likely Supabase service role key) found in bundle. Service role keys bypass all RLS policies.",
        "business": "If this is a service role key, it bypasses all your database security rules. Attackers have full unrestricted access to your entire database.",
    },
    {
        "id": "private_key_header",
        "name": "Private Key in Source",
        "pattern": r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----',
        "severity": "critical",
        "category": "Exposed Credential",
        "technical": "Private key header found in bundle. Private keys should never appear in client-side code.",
        "business": "A leaked private key can allow attackers to decrypt communications, forge signatures, or impersonate your server.",
    },
    {
        "id": "mailgun_key",
        "name": "Mailgun API Key",
        "pattern": r'(?<![A-Za-z0-9_-])key-[a-zA-Z0-9]{32}(?![A-Za-z0-9_-])',
        "severity": "high",
        "category": "Exposed API Key",
        "technical": "Mailgun API key pattern detected in bundle.",
        "business": "Attackers can send bulk emails from your Mailgun account, damaging your sender reputation and consuming your quota.",
    },
    {
        "id": "twilio_key",
        "name": "Twilio API Key / Auth Token",
        "pattern": r'(?<![A-Za-z0-9_-])SK[a-f0-9]{32}(?![A-Za-z0-9_-])',
        "severity": "high",
        "category": "Exposed API Key",
        "technical": "Twilio API key detected in bundle.",
        "business": "Attackers can send SMS messages billed to your account or access call logs and user phone numbers.",
    },
    {
        "id": "postmark_key",
        "name": "Postmark Server Token",
        "pattern": r'(?i)postmark.{0,20}[\'"][a-f0-9\-]{36}[\'"]',
        "severity": "high",
        "category": "Exposed API Key",
        "technical": "Postmark server token detected in client-side code.",
        "business": "Attackers can send emails from your Postmark account and access email analytics and data.",
    },
    {
        "id": "database_connection_string",
        "name": "Database Connection String With Credentials",
        "pattern": r'(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[^/\s:@"\'`<>\[\]{}$]{1,64}:[^/\s@"\'`<>\[\]{}$]{4,128}@[^\s"\'`<>]+',
        "severity": "critical",
        "category": "Exposed Credential",
        "technical": "Database URI containing an embedded username and password was found in source or bundle.",
        "business": "Anyone with this connection string can connect directly to your database, dump all records, or wipe your data.",
    },
    {
        "id": "stripe_webhook_secret",
        "name": "Stripe Webhook Signing Secret",
        "pattern": r'whsec_[a-zA-Z0-9]{20,80}',
        "severity": "critical",
        "category": "Exposed Credential",
        "technical": "Stripe webhook signing secret (whsec_) found in client-visible code.",
        "business": "Attackers can forge valid Stripe webhook signatures to spoof payment_succeeded events and unlock paid plans for free.",
    },
    {
        "id": "slack_webhook_url",
        "name": "Slack Incoming Webhook URL",
        "pattern": r'https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}',
        "severity": "medium",
        "category": "Exposed Webhook",
        "technical": "Slack incoming webhook URL exposed in code or bundle.",
        "business": "Anyone can post spoofed alerts or phishing messages directly into your team Slack channels.",
    },
    {
        "id": "discord_webhook_url",
        "name": "Discord Webhook URL",
        "pattern": r'https://(?:discord|discordapp)\.com/api/webhooks/\d{15,25}/[A-Za-z0-9_-]{40,}',
        "severity": "medium",
        "category": "Exposed Webhook",
        "technical": "Discord webhook URL exposed in code or bundle.",
        "business": "Anyone can spam or post malicious phishing links to your Discord server channels.",
    },
    {
        "id": "groq_api_key",
        "name": "Groq API Key",
        "pattern": r'\bgsk_[a-zA-Z0-9]{20,80}',
        "severity": "critical",
        "category": "Exposed API Key",
        "technical": "Groq API key (gsk_) found in client-visible code.",
        "business": "Attackers can run AI inference billed to your Groq account and exhaust your rate limits.",
    },
    {
        "id": "resend_api_key",
        "name": "Resend Email API Key",
        "pattern": r'\bre_[a-zA-Z0-9]{6,}_[a-zA-Z0-9]{10,}',
        "severity": "high",
        "category": "Exposed API Key",
        "technical": "Resend API key (re_) detected in client-visible code.",
        "business": "Attackers can send phishing emails from your verified domain and exhaust your email quota.",
    },
    {
        "id": "supabase_secret_key",
        "name": "Supabase Secret Key",
        "pattern": r'\bsb_secret_[a-zA-Z0-9_-]{15,}',
        "severity": "critical",
        "category": "Exposed Credential",
        "technical": "Supabase secret key (sb_secret_) found in client-visible code. Secret keys bypass all RLS policies.",
        "business": "Attackers gain unrestricted administrative access to your Supabase database and storage.",
    },
    {
        "id": "huggingface_token",
        "name": "Hugging Face Access Token",
        "pattern": r'\bhf_[a-zA-Z0-9]{30,}',
        "severity": "high",
        "category": "Exposed API Key",
        "technical": "Hugging Face API token (hf_) detected in code.",
        "business": "Attackers can access private models/datasets or incur inference charges on your Hugging Face account.",
    },
]


# Provider token formats. Each starts with a fixed prefix and has an exact length, so a match is
# almost never anything but a real token. (name, regex, severity, what the key can do)
_TOKEN_FORMATS = [
    ("GitHub Fine-Grained Token", r'github_pat_\w{82}', "critical", "read and change your repositories, secrets and workflows"),
    ("GitHub App or Refresh Token", r'gh[usr]_[0-9a-zA-Z]{36}', "critical", "act as a GitHub app or user"),
    ("GitLab Token", r'(?:glpat|gldt|glrt)-[0-9a-zA-Z_\-]{20}', "critical", "read and change your GitLab projects"),
    ("Slack Token", r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*', "critical", "read your Slack messages and post as your workspace"),
    ("PyPI Upload Token", r'pypi-AgEIcHlwaS5vcmc[\w-]{50,1000}', "critical", "publish new versions of your Python packages (supply-chain attack)"),
    ("npm Access Token", r'(?i:npm_[a-z0-9]{36})', "critical", "publish new versions of your npm packages (supply-chain attack)"),
    ("Anthropic Admin Key", r'sk-ant-admin01-[a-zA-Z0-9_\-]{93}AA', "critical", "manage your Anthropic organization and spend"),
    ("Perplexity API Key", r'pplx-[a-zA-Z0-9]{48}', "high", "spend your Perplexity credit"),
    ("OpenRouter API Key", r'sk-or-v1-[a-f0-9]{64}', "high", "spend your OpenRouter credit"),
    ("Hugging Face Organization Token", r'api_org_[a-zA-Z]{34}', "high", "read and change your Hugging Face models"),
    ("Databricks Token", r'dapi[a-f0-9]{32}(?:-\d)?', "critical", "run queries and jobs in your Databricks workspace"),
    ("DigitalOcean Token", r'do[po]_v1_[a-f0-9]{64}', "critical", "create and delete your DigitalOcean servers"),
    ("Shopify Token", r'shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}', "critical", "read and change your shop's orders and customers"),
    ("Notion Token", r'ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3}', "high", "read your Notion pages"),
    ("Linear API Key", r'lin_api_[a-zA-Z0-9]{40}', "high", "read and change your Linear workspace"),
    ("Postman API Key", r'PMAK-[a-f0-9]{24}-[a-f0-9]{34}', "high", "read your API collections and environments"),
    ("Pulumi Access Token", r'pul-[a-f0-9]{40}', "high", "change your cloud infrastructure"),
    ("Doppler Token", r'dp\.pt\.[a-zA-Z0-9]{43}', "high", "read the secrets stored in Doppler"),
    ("PlanetScale Token", r'pscale_(?:tkn|oauth|pw)_[\w=.\-]{32,64}', "high", "connect to your database"),
    ("Heroku API Key", r'HRKU-AA[0-9a-zA-Z_-]{58}', "high", "manage your Heroku apps"),
    ("Sentry User Token", r'sntryu_[a-f0-9]{64}', "high", "read your Sentry projects"),
    ("HashiCorp Vault Token", r'hvs\.[\w-]{90,120}', "critical", "read the secrets stored in Vault"),
    ("AWS Temporary Access Key", r'(?<![A-Z0-9])ASIA[0-9A-Z]{16}(?![A-Z0-9])', "high", "use your AWS account until it expires"),
]
SECRET_PATTERNS += [
    {
        "id": "token_" + re.sub(r"\W+", "_", name.lower()).strip("_"),
        "name": f"{name} in Code",
        "pattern": r"(?<![A-Za-z0-9_-])(?:" + rx + r")(?![A-Za-z0-9_-])",
        "severity": sev,
        "category": "Exposed Credential",
        "technical": f"A {name.lower()} was found in source or a bundle.",
        "business": f"Anyone who can read this file can {power}. Revoke the token and issue a new one.",
    }
    for name, rx, sev, power in _TOKEN_FORMATS
]


_PLACEHOLDER_PASSWORDS = {
    "pass", "password", "passwd", "pwd", "secret", "changeme", "change_me", "example", "yourpassword",
    "your_password", "yourpass", "mypassword", "my_password", "dbpassword", "db_password", "pass1234",
}


def scan_for_secrets(content: str, source_file: str = "bundle") -> List[Dict[str, Any]]:
    import base64
    import json
    
    findings = []
    seen = set()

    for pattern_def in SECRET_PATTERNS:
        try:
            matches = re.finditer(pattern_def["pattern"], content)
            for match in matches:
                matched_text = match.group(0)
                
                # Differentiate Supabase service_role JWTs from anon keys and unrelated HS256 JWTs
                if pattern_def["id"] == "supabase_service_key":
                    parts = matched_text.split('.')
                    if len(parts) != 3:
                        continue
                    try:
                        payload_b64 = parts[1]
                        payload_b64 += "=" * ((4 - len(payload_b64) % 4) % 4)
                        payload_json = json.loads(base64.urlsafe_b64decode(payload_b64).decode('utf-8'))
                        role = str(payload_json.get("role", "")).lower()
                        issuer = str(payload_json.get("iss", "")).lower()
                        if role == "anon":
                            continue  # anon keys are safe to expose
                        is_supabase_privileged = role in ("service_role", "supabase_admin") or (
                            "supabase" in issuer and role != "authenticated"
                        )
                        if not is_supabase_privileged:
                            continue  # Not a privileged Supabase key (e.g. demo or unrelated HS256 JWT)
                    except Exception:
                        continue

                if pattern_def["id"] == "database_connection_string":
                    userinfo, _, host = matched_text.split("://", 1)[1].partition("@")
                    password = userinfo.split(":", 1)[1].lower()
                    local_host = re.match(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|[\w.-]*example\.(?:com|org|net))\b", host.lower())
                    if re.fullmatch(r"[x*•.\-_]+", password) or (password in _PLACEHOLDER_PASSWORDS and local_host):
                        continue  # documentation example such as user:pass@localhost

                if pattern_def["id"] != "database_connection_string" and _looks_fake(matched_text):
                    continue  # documentation or test value such as AKIAIOSFODNN7EXAMPLE or xxxxxxxx

                # Deduplicate — same pattern + same first 8 chars
                dedup_key = f"{pattern_def['id']}:{matched_text[:8]}"
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                # Redact for evidence — show first 6 chars only
                redacted = matched_text[:6] + "*" * min(len(matched_text) - 6, 20)

                findings.append({
                    "pattern_id": pattern_def["id"],
                    "name": pattern_def["name"],
                    "severity": pattern_def["severity"],
                    "category": pattern_def["category"],
                    "technical": pattern_def["technical"],
                    "business": pattern_def["business"],
                    "evidence": redacted,
                    "location": source_file,
                })
        except re.error:
            continue

    findings.extend(_generic_secrets(content, source_file, {f["location"] + f["evidence"] for f in findings}))
    return findings

def _looks_fake(value: str) -> bool:
    lowered = value.lower()
    return bool(re.search(r"(.)\1{9,}", value)) or "example" in lowered or "xxxxx" in lowered or "your_" in lowered or "your-" in lowered


def _entropy(value: str) -> float:
    import math
    return -sum((value.count(c) / len(value)) * math.log2(value.count(c) / len(value)) for c in set(value))


_SECRET_NAME = (r"(?:secret|passw(?:or)?d|passwd|pwd|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
                r"private[_-]?key|client[_-]?secret|secret[_-]?key|bearer)")
_GENERIC_ASSIGNMENT = re.compile(r"""(?ix)
    (?P<name>[\w.\-]*""" + _SECRET_NAME + r"""[\w.\-]*)["']?\s*[:=]\s*["'](?P<value>[^"'\s]{20,128})["']""")
_NOT_A_SECRET_VALUE = re.compile(
    r"^(?:https?://|/|\./|\.\./|process\.env|os\.environ|import\b)|[({}$<>]|change[_-]?me|replace|placeholder|"
    r"dummy|sample|your[_-]|fake|redacted|password|test|todo|secret|example", re.IGNORECASE)
_NOT_SECRET_FILES = re.compile(r"(?:^|[\\/])(?:tests?|__tests__|spec|mocks?|fixtures?|docs?|examples?|samples?)[\\/]|"
                               r"(?:\.test\.|\.spec\.|_test\.|test_|\.md$|\.lock$|-lock\.|\.example|\.sample|\.template)", re.IGNORECASE)


def _generic_secrets(content: str, source_file: str, already: set) -> List[Dict[str, Any]]:
    """
    A value assigned to a secret-sounding name that looks random. GitHub's own detection of these is opt-in
    and ignores low-entropy values; this is stricter about what counts, so it can run on every push.
    """
    if _NOT_SECRET_FILES.search(source_file.replace("\\", "/")):
        return []
    for m in _GENERIC_ASSIGNMENT.finditer(content):
        value = m.group("value")
        # Supabase's client key is public. Private keys have a separate provider rule.
        if re.fullmatch(r"sb_publishable_[A-Za-z0-9_-]{31}", value):
            continue
        if _NOT_A_SECRET_VALUE.search(value) or _looks_fake(value):
            continue
        if not (re.search(r"\d", value) and re.search(r"[A-Za-z]", value)) or _entropy(value) < 3.6:
            continue
        evidence = value[:4] + "*" * 12
        if source_file + evidence in already:
            continue
        return [{
            "pattern_id": "generic_hardcoded_secret",
            "name": f"Hardcoded Secret Assigned to '{m.group('name')[:40]}'",
            "severity": "high",
            "category": "Exposed Credential",
            "technical": "A long, random-looking value is written directly in the file next to a name that says it is a secret.",
            "business": "Anyone who can read the repository can use it. Move it to an environment variable and rotate it.",
            "evidence": evidence,
            "location": source_file,
        }]
    return []
