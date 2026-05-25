import re
from typing import List, Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)

# Keys that should NEVER be prefixed with NEXT_PUBLIC_ or VITE_
NEVER_PUBLIC = [
    "secret", "private", "key", "token", "password",
    "passwd", "pwd", "auth", "api_key", "apikey",
    "stripe", "openai", "anthropic", "aws", "sendgrid",
    "mailgun", "twilio", "github", "jwt", "webhook",
    "database", "db_", "postgres", "mongo", "redis",
    "firebase_admin", "google_application", "google_client_secret",
    "nextauth_secret", "clerk_secret",
]

# Keys that are OK to be public
OK_PUBLIC = [
    "next_public_supabase_url",
    "next_public_supabase_anon_key",
    "next_public_app_url",
    "next_public_site_url",
    "next_public_vercel_url",
    "next_public_google_analytics",
    "next_public_gtm",
    "next_public_posthog_key",
    "next_public_stripe_publishable_key",
    "vite_supabase_url",
    "vite_supabase_anon_key",
]

# Payment/service providers — if public key is found, secret should be server-side
PAYMENT_PROVIDERS = {
    "stripe": {"public_indicators": ["PUBLISHABLE", "PUBLIC_KEY"], "secret_var": "STRIPE_SECRET_KEY"},
}


def analyze_env_names(env_text: str) -> List[Dict[str, Any]]:
    """
    Analyze environment variable names only — no values.
    Detects secrets incorrectly prefixed with NEXT_PUBLIC_ / VITE_.
    Also detects dangerous env var patterns like AWS keys, debug mode, etc.
    """
    findings = []

    # Extract just the variable names
    lines = env_text.strip().split('\n')
    var_names = []

    for line in lines:
        line = line.strip()
        # Skip comments and empty lines
        if not line or line.startswith('#'):
            continue
        # Extract name — everything before = or just the whole line
        name = line.split('=')[0].strip().upper()
        if name:
            var_names.append(name)

    var_names_lower = [n.lower() for n in var_names]

    # ── 1. NEXT_PUBLIC_ / VITE_ secrets ──────────────────────────────────────
    public_prefixes = ("NEXT_PUBLIC_", "VITE_", "REACT_APP_")
    for name in var_names:
        matched_prefix = next((p for p in public_prefixes if name.startswith(p)), None)
        if not matched_prefix:
            continue

        # Skip known OK public vars
        if name.lower() in OK_PUBLIC:
            continue

        name_lower = name.lower()

        # Check if this public var contains a secret keyword
        exposed_keywords = [
            kw for kw in NEVER_PUBLIC
            if kw in name_lower
        ]

        if exposed_keywords:
            findings.append({
                "id": f"env_public_secret_{name}",
                "name": f"Secret Variable Exposed as {matched_prefix}: {name}",
                "severity": "critical",
                "category": "Misconfigured Environment Variable",
                "technical": (
                    f"Variable '{name}' is prefixed with {matched_prefix} "
                    f"which causes the build tool to bundle it into client-side JavaScript. "
                    f"This variable name contains '{exposed_keywords[0]}' "
                    "suggesting it holds a secret value."
                ),
                "business": (
                    f"The value of '{name}' is compiled into your app's "
                    "JavaScript files and visible to every user who opens DevTools. "
                    "Attackers routinely scan public JS bundles for exactly this pattern. "
                    "Move this to a server-side API route where it is never exposed."
                ),
                "evidence": f"Variable name: {name}",
                "fix": (
                    f"// 1. Remove {matched_prefix} prefix:\n"
                    f"// Change: {name}=your_value\n"
                    f"// To:     {name.replace(matched_prefix, '')}=your_value\n\n"
                    f"// 2. Move usage to a server-side API route:\n"
                    f"const value = process.env.{name.replace(matched_prefix, '')};"
                )
            })

    # ── 2. Check for missing server-side equivalents ──────────────────────────
    has_stripe_public = any('STRIPE_PUBLISHABLE' in n or 'STRIPE_PUBLIC' in n for n in var_names)
    has_stripe_secret = any('STRIPE_SECRET' in n for n in var_names)

    if has_stripe_public and not has_stripe_secret:
        findings.append({
            "id": "env_stripe_secret_missing",
            "name": "Stripe Publishable Key Present But No Secret Key Variable",
            "severity": "info",
            "category": "Environment Variable Review",
            "technical": "STRIPE_PUBLISHABLE key found but no STRIPE_SECRET_KEY variable detected.",
            "business": "Make sure your Stripe secret key is stored as a server-side env var for payment processing.",
            "evidence": "Stripe public key found, secret key not found in env names",
            "fix": "Add STRIPE_SECRET_KEY=sk_live_... to your server environment (not NEXT_PUBLIC_)"
        })

    # ── 3. Check for database URL exposure ───────────────────────────────────
    db_url_public = [
        n for n in var_names
        if n.startswith(('NEXT_PUBLIC_', 'VITE_', 'REACT_APP_')) and any(
            db in n for db in ['DATABASE', 'DB_URL', 'POSTGRES', 'MONGO', 'MYSQL']
        )
    ]

    for var in db_url_public:
        findings.append({
            "id": f"env_db_url_public_{var}",
            "name": f"Database URL Exposed as Public Variable: {var}",
            "severity": "critical",
            "category": "Misconfigured Environment Variable",
            "technical": (
                f"Database connection string '{var}' is prefixed with a public env prefix. "
                "This exposes your database host, port, username, and password "
                "to every user who visits your site."
            ),
            "business": (
                "Your database connection string is public. "
                "Anyone can use it to connect directly to your database "
                "and bypass all your application security entirely."
            ),
            "evidence": f"Variable: {var}",
            "fix": (
                f"// Remove NEXT_PUBLIC_ / VITE_ prefix immediately:\n"
                f"// {var} → {re.sub(r'^(NEXT_PUBLIC_|VITE_|REACT_APP_)', '', var)}\n"
                "// Database URLs must NEVER be in client-side code."
            )
        })

    # ── 4. NEW: AWS credentials present ──────────────────────────────────────
    has_aws_key = any('AWS_ACCESS_KEY_ID' in n for n in var_names)
    has_aws_secret = any('AWS_SECRET_ACCESS_KEY' in n for n in var_names)

    if has_aws_key or has_aws_secret:
        findings.append({
            "id": "env_aws_credentials",
            "name": "AWS Credentials Found in Environment File",
            "severity": "critical",
            "category": "Cloud Credential Exposure",
            "technical": (
                "AWS_ACCESS_KEY_ID and/or AWS_SECRET_ACCESS_KEY found in this environment file. "
                "If this file is committed to git or exposed, your entire AWS account is compromised."
            ),
            "business": (
                "AWS credential leaks are the #1 cause of surprise cloud bills. "
                "Bots scan GitHub for AWS keys 24/7 — keys are typically abused within minutes. "
                "Common attacks: crypto mining ($50k+ bills), data exfiltration, ransomware. "
                "Use IAM roles, AWS Secrets Manager, or short-lived tokens instead."
            ),
            "evidence": f"Found: {', '.join(n for n in var_names if 'AWS_' in n and ('KEY' in n or 'SECRET' in n))}",
            "fix": (
                "// Never store AWS keys in .env files for production.\n"
                "// Use IAM roles if running on AWS (EC2, Lambda, ECS).\n"
                "// For local dev, use AWS SSO or aws configure with MFA.\n"
                "// If leaked: rotate immediately at AWS IAM console."
            )
        })

    # ── 5. NEW: Stripe secret key (sk_live_) ─────────────────────────────────
    stripe_secret_vars = [n for n in var_names if 'STRIPE_SECRET' in n or 'SK_LIVE' in n]
    stripe_public_prefix = [n for n in var_names if n.startswith(('NEXT_PUBLIC_', 'VITE_')) and 'STRIPE' in n and 'SECRET' in n]

    if stripe_public_prefix:
        findings.append({
            "id": "env_stripe_secret_public",
            "name": "Stripe Secret Key Exposed as Public Variable",
            "severity": "critical",
            "category": "Payment Credential Exposure",
            "technical": f"Stripe secret key found in public env variable: {', '.join(stripe_public_prefix)}",
            "business": (
                "Your Stripe secret key is in client-side code. "
                "Anyone can read it and use it to: charge any card, issue refunds to themselves, "
                "access all your customer payment data, or create payouts to their own account. "
                "Rotate this key immediately."
            ),
            "evidence": f"Public Stripe secret: {', '.join(stripe_public_prefix)}",
            "fix": (
                "// Remove NEXT_PUBLIC_ / VITE_ prefix from Stripe secret key.\n"
                "// Stripe secret keys (sk_live_) must ONLY exist in server-side code.\n"
                "// Rotate the key immediately at https://dashboard.stripe.com/apikeys"
            )
        })

    # ── 6. NEW: Twilio / SendGrid / Mailgun credentials ──────────────────────
    messaging_vars = [
        n for n in var_names
        if any(svc in n for svc in ['TWILIO_AUTH_TOKEN', 'SENDGRID_API_KEY', 'MAILGUN_API_KEY', 'MAILGUN_SECRET'])
    ]
    messaging_public = [n for n in messaging_vars if n.startswith(('NEXT_PUBLIC_', 'VITE_'))]

    if messaging_public:
        findings.append({
            "id": "env_messaging_secret_public",
            "name": f"Messaging Service Secret Exposed as Public Variable: {', '.join(messaging_public)}",
            "severity": "high",
            "category": "Service Credential Exposure",
            "technical": f"Messaging API keys found in public env variables: {', '.join(messaging_public)}",
            "business": (
                "Email/SMS service credentials exposed in client code allow attackers to: "
                "send spam from your domain (getting it blacklisted), "
                "rack up usage bills, or access all your email/SMS history. "
                "Move to server-side only."
            ),
            "evidence": f"Public messaging keys: {', '.join(messaging_public)}",
            "fix": "Remove NEXT_PUBLIC_ / VITE_ prefix. Use server-side API routes for all email/SMS sending."
        })

    # ── 7. NEW: GitHub token ──────────────────────────────────────────────────
    github_vars = [n for n in var_names if any(g in n for g in ['GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_PAT', 'GH_PAT'])]
    github_public = [n for n in github_vars if n.startswith(('NEXT_PUBLIC_', 'VITE_'))]

    if github_public:
        findings.append({
            "id": "env_github_token_public",
            "name": "GitHub Token Exposed as Public Variable",
            "severity": "high",
            "category": "Version Control Credential Exposure",
            "technical": f"GitHub personal access token found in public env variable: {', '.join(github_public)}",
            "business": (
                "GitHub tokens allow full access to all repositories you have access to. "
                "Attackers can read private code, push malicious changes, delete repositories, "
                "or access secrets stored in GitHub Actions."
            ),
            "evidence": f"Public GitHub token vars: {', '.join(github_public)}",
            "fix": "Remove NEXT_PUBLIC_ / VITE_ prefix. GitHub tokens must never reach client-side code."
        })

    # ── 8. NEW: Debug / Development mode in production ───────────────────────
    debug_vars = [n for n in var_names if n in ('DEBUG', 'NODE_ENV', 'APP_ENV', 'FLASK_DEBUG', 'DJANGO_DEBUG')]
    for var in debug_vars:
        # Find the value from original text
        for line in lines:
            if line.upper().startswith(var + '='):
                value = line.split('=', 1)[1].strip().strip('"\'').lower()
                if value in ('true', '1', 'development', 'dev', 'debug'):
                    findings.append({
                        "id": f"env_debug_mode_{var.lower()}",
                        "name": f"Debug / Development Mode Enabled: {var}={value}",
                        "severity": "high",
                        "category": "Security Misconfiguration",
                        "technical": (
                            f"{var}={value} enables debug mode. "
                            "In production, this typically enables stack traces in error responses, "
                            "verbose logging, hot reload, and detailed error pages — "
                            "all of which expose internal implementation details."
                        ),
                        "business": (
                            "Debug mode in production leaks stack traces, file paths, "
                            "and internal logic to anyone who triggers an error. "
                            "This gives attackers a detailed map of your code internals. "
                            f"Set {var}=false (or NODE_ENV=production) before deploying."
                        ),
                        "evidence": f"{var}={value}",
                        "fix": f"// Set in production:\n{var}=false\n// Or: NODE_ENV=production"
                    })
                break

    # ── 9. NEW: Webhook secret missing when payment vars present ─────────────
    has_payment_vars = any(
        any(p in n for p in ['STRIPE', 'LEMON', 'LEMONSQUEEZY', 'PADDLE', 'PAYPAL'])
        for n in var_names
    )
    has_webhook_secret = any('WEBHOOK_SECRET' in n or 'WEBHOOK_SIG' in n for n in var_names)

    if has_payment_vars and not has_webhook_secret:
        findings.append({
            "id": "env_webhook_secret_missing",
            "name": "Payment Integration Found But No Webhook Secret Defined",
            "severity": "high",
            "category": "Missing Webhook Security",
            "technical": (
                "Payment provider variables were found but no WEBHOOK_SECRET variable detected. "
                "Without verifying webhook signatures, your payment endpoint cannot confirm "
                "that events are actually from your payment provider."
            ),
            "business": (
                "Without webhook signature verification, anyone can send a fake "
                "'payment_succeeded' event to your webhook endpoint and get orders processed for free. "
                "This is a real attack pattern. Add WEBHOOK_SECRET and verify signatures on every event."
            ),
            "evidence": f"Payment vars found: {', '.join(n for n in var_names if any(p in n for p in ['STRIPE', 'LEMON', 'PADDLE']))}, no webhook secret",
            "fix": (
                "// 1. Add to .env:\n"
                "STRIPE_WEBHOOK_SECRET=whsec_...\n\n"
                "// 2. Verify in webhook handler:\n"
                "const event = stripe.webhooks.constructEvent(\n"
                "  rawBody, signature, process.env.STRIPE_WEBHOOK_SECRET\n"
                ");"
            )
        })

    # ── 10. NEW: NEXTAUTH_SECRET missing or weak ──────────────────────────────
    has_nextauth = any('NEXTAUTH' in n for n in var_names)
    has_nextauth_secret = any('NEXTAUTH_SECRET' in n for n in var_names)

    if has_nextauth and not has_nextauth_secret:
        findings.append({
            "id": "env_nextauth_secret_missing",
            "name": "NextAuth Configuration Found But NEXTAUTH_SECRET Missing",
            "severity": "high",
            "category": "Missing Authentication Secret",
            "technical": (
                "NextAuth variables found but NEXTAUTH_SECRET is not defined. "
                "NEXTAUTH_SECRET is used to sign and encrypt session tokens. "
                "Without it, NextAuth will use an insecure default or throw errors in production."
            ),
            "business": (
                "Without NEXTAUTH_SECRET, your session tokens may be unsigned (forgeable) "
                "or your auth will fail entirely in production. "
                "Generate a strong secret and add it to your environment."
            ),
            "evidence": f"NextAuth vars found without NEXTAUTH_SECRET",
            "fix": (
                "// Generate a strong secret:\n"
                "// openssl rand -base64 32\n\n"
                "// Add to .env:\n"
                "NEXTAUTH_SECRET=your_generated_32_char_secret_here\n"
                "NEXTAUTH_URL=https://your-domain.com"
            )
        })

    # ── 11. NEW: ADMIN_PASSWORD or weak default value hardcoded ──────────────
    # Scan for lines like ADMIN_PASSWORD=admin or SECRET_KEY=secret
    WEAK_VALUES = ['admin', 'password', 'secret', 'test', 'demo', '123456', 'changeme', 'default', 'example']
    for line in lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if '=' not in line:
            continue
        var_part, _, val_part = line.partition('=')
        var_part = var_part.strip().upper()
        val_part = val_part.strip().strip('"\'').lower()

        is_sensitive_var = any(
            kw in var_part.lower() for kw in ['password', 'secret', 'key', 'token', 'admin', 'credential']
        )
        is_weak_value = val_part in WEAK_VALUES or val_part == ''

        if is_sensitive_var and is_weak_value and val_part:
            findings.append({
                "id": f"env_weak_hardcoded_value_{var_part.lower()}",
                "name": f"Weak/Default Value Hardcoded in '{var_part}'",
                "severity": "high",
                "category": "Hardcoded Weak Credential",
                "technical": (
                    f"Variable '{var_part}' has a weak or default value: '{val_part}'. "
                    "This is likely a placeholder that was never replaced before deployment."
                ),
                "business": (
                    f"If '{var_part}={val_part}' reaches production, attackers can guess this "
                    "credential immediately using common wordlists. "
                    "Replace with a strong, randomly generated value before deploying."
                ),
                "evidence": f"{var_part}={val_part}",
                "fix": (
                    f"// Generate a strong value:\n"
                    f"// openssl rand -base64 32\n\n"
                    f"// Replace placeholder:\n"
                    f"// {var_part}=your_strong_random_value_here"
                )
            })

    # ── 12. NEW: .env file potentially committed to git ────────────────────────
    # We detect this by checking if .gitignore content was passed — if the user
    # passes content that looks like a real .env with actual values (not all placeholders),
    # we warn them to check their .gitignore
    has_real_values = sum(
        1 for line in lines
        if '=' in line and not line.startswith('#')
        and len(line.split('=', 1)[1].strip()) > 3
    )
    looks_like_real_env = has_real_values >= 3

    # Check if the text itself mentions .gitignore or git context
    has_gitignore_hint = '.gitignore' in env_text or 'git' in env_text.lower()

    if looks_like_real_env and not has_gitignore_hint:
        findings.append({
            "id": "env_possible_git_commit_risk",
            "name": "Real .env Values Detected — Ensure This File Is in .gitignore",
            "severity": "high",
            "category": "Credential Exposure Risk",
            "technical": (
                f"This environment file contains {has_real_values} real values (not placeholders). "
                "If .env is not listed in .gitignore, a single 'git add .' will commit all "
                "your secrets to version history permanently."
            ),
            "business": (
                ".env files committed to GitHub are scraped by bots within seconds. "
                "Even if you delete the file later, git history retains the secrets forever. "
                "Ensure .env is in your .gitignore and consider rotating all keys as a precaution."
            ),
            "evidence": f"{has_real_values} non-placeholder env values detected",
            "fix": (
                "# Add to .gitignore:\n"
                ".env\n"
                ".env.local\n"
                ".env.production\n"
                ".env.*.local\n\n"
                "# If already committed — remove from git tracking:\n"
                "git rm --cached .env\n"
                "git commit -m 'Remove .env from tracking'\n"
                "# Then rotate ALL secrets that were exposed."
            )
        })

    # ── 13. NEW: Multiple env files without consistent .gitignore coverage ─────
    env_file_variants = [n for n in var_names if 'ENV' in n and 'FILE' in n]
    # Check if env text looks like it has multiple env file references
    env_variants_referenced = sum(
        1 for variant in ['.env.local', '.env.production', '.env.staging', '.env.development']
        if variant in env_text
    )
    if env_variants_referenced >= 2:
        findings.append({
            "id": "env_multiple_env_files",
            "name": "Multiple Environment Files Detected — Verify .gitignore Coverage",
            "severity": "medium",
            "category": "Environment File Management",
            "technical": (
                f"References to {env_variants_referenced} environment file variants found. "
                "Each variant must be individually listed in .gitignore. "
                "A wildcard pattern like .env.* ensures all variants are excluded."
            ),
            "business": (
                "Production .env files often contain the highest-privilege credentials. "
                "If .env.production is accidentally committed while only .env is in .gitignore, "
                "your production secrets are exposed. Use .env.* wildcard in .gitignore."
            ),
            "evidence": f"{env_variants_referenced} env file variants referenced",
            "fix": (
                "# Use wildcard in .gitignore:\n"
                ".env\n"
                ".env.*\n"
                "!.env.example  # Keep the example file for documentation\n"
                "!.env.template"
            )
        })

    # ── 14. Summary if all clear ───────────────────────────────────────────────
    if not findings:
        findings.append({
            "id": "env_looks_ok",
            "name": "No Environment Variable Security Issues Detected",
            "severity": "info",
            "category": "Environment Variable Analysis",
            "technical": "No secret keywords found in public env prefixes and no dangerous configurations detected.",
            "business": "Your environment variable naming looks correct at a basic level.",
            "evidence": f"Checked {len(var_names)} variable names",
            "fix": None
        })

    logger.info(f"Env analysis complete — {len(findings)} findings")
    return findings