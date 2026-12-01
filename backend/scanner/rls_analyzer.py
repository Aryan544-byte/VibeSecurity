import re
from typing import List, Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)


def analyze_rls_policies(sql_code: str) -> List[Dict[str, Any]]:
    """
    Analyze pasted Supabase RLS policy SQL.
    Checks for common misconfigurations.
    """
    findings = []
    sql_lower = sql_code.lower()

    # ── 1. USING(true) — open read access ────────────────────────────────────
    using_true_pattern = re.compile(
        r'using\s*\(\s*true\s*\)',
        re.IGNORECASE
    )
    matches = using_true_pattern.finditer(sql_code)
    for match in matches:
        context = _get_context(sql_code, match.start(), 200)
        findings.append({
            "id": "rls_using_true",
            "name": "RLS Policy Uses USING(true) — All Rows Readable",
            "severity": "critical",
            "category": "RLS Misconfiguration",
            "technical": (
                "USING(true) in a SELECT policy means every row in the table "
                "is returned to any authenticated (or anonymous) user. "
                "There is no ownership filter applied. "
                f"Found in: {context.strip()[:120]}"
            ),
            "business": (
                "Every user of your app can read every other user's data. "
                "If this table has emails, names, or any personal information, "
                "it is fully exposed to all your users right now. "
                "Fix: change USING(true) to USING(auth.uid() = user_id)."
            ),
            "evidence": match.group(0),
            "fix": (
                "-- Replace USING(true) with ownership check:\n"
                "CREATE POLICY \"users_read_own\" ON your_table\n"
                "FOR SELECT USING (auth.uid() = user_id);"
            )
        })

    # ── 2. WITH CHECK(true) — open write access ───────────────────────────────
    check_true_pattern = re.compile(
        r'with\s+check\s*\(\s*true\s*\)',
        re.IGNORECASE
    )
    matches = check_true_pattern.finditer(sql_code)
    for match in matches:
        findings.append({
            "id": "rls_check_true",
            "name": "RLS Policy Uses WITH CHECK(true) — Anyone Can Write Any Row",
            "severity": "critical",
            "category": "RLS Misconfiguration",
            "technical": (
                "WITH CHECK(true) on an INSERT or UPDATE policy allows any user "
                "to write any data to this table with no validation. "
                "No ownership or identity check is applied on writes."
            ),
            "business": (
                "Any logged-in user can insert or update any row in this table. "
                "This means users can overwrite other users' data, "
                "escalate their own privileges, or corrupt your database. "
                "Fix: add WITH CHECK(auth.uid() = user_id)."
            ),
            "evidence": match.group(0),
            "fix": (
                "-- Replace WITH CHECK(true) with ownership check:\n"
                "CREATE POLICY \"users_write_own\" ON your_table\n"
                "FOR INSERT WITH CHECK (auth.uid() = user_id);"
            )
        })

    # ── 3. No RLS enabled at all ──────────────────────────────────────────────
    has_enable_rls = re.search(
        r'enable\s+row\s+level\s+security',
        sql_lower
    )
    has_create_policy = re.search(r'create\s+policy', sql_lower)
    policy_targets = [
        t.strip('"').lower()
        for t in re.findall(r'create\s+policy\s+(?:"[^"]+"|\w+)\s+on\s+([a-zA-Z0-9_."]+)', sql_lower)
    ]
    has_create_table = bool(re.search(r'create\s+table\b', sql_lower))
    only_system_tables = bool(policy_targets) and not has_create_table and all(
        t in {"realtime.messages", "storage.objects", "storage.buckets"} for t in policy_targets
    )

    if has_create_policy and not has_enable_rls and not only_system_tables:
        findings.append({
            "id": "rls_not_enabled",
            "name": "RLS Policies Defined But RLS Not Enabled on Table",
            "severity": "critical",
            "category": "RLS Misconfiguration",
            "technical": (
                "CREATE POLICY statements found but no "
                "ALTER TABLE ... ENABLE ROW LEVEL SECURITY statement detected. "
                "Policies have no effect unless RLS is explicitly enabled."
            ),
            "business": (
                "You wrote security rules but they are not active. "
                "Your table is completely unprotected — all data is readable "
                "and writable by anyone. "
                "Add: ALTER TABLE your_table ENABLE ROW LEVEL SECURITY;"
            ),
            "evidence": "CREATE POLICY found without ENABLE ROW LEVEL SECURITY",
            "fix": (
                "-- Enable RLS first, then your policies take effect:\n"
                "ALTER TABLE your_table ENABLE ROW LEVEL SECURITY;\n"
                "ALTER TABLE your_table FORCE ROW LEVEL SECURITY;"
            )
        })

    # ── 4. Missing WITH CHECK on INSERT policy ────────────────────────────────
    insert_policies = re.finditer(
        r'for\s+insert[^;]*;',
        sql_code,
        re.IGNORECASE | re.DOTALL
    )
    for match in insert_policies:
        policy_text = match.group(0)
        if 'with check' not in policy_text.lower():
            findings.append({
                "id": "rls_insert_no_check",
                "name": "INSERT Policy Missing WITH CHECK Clause",
                "severity": "high",
                "category": "RLS Misconfiguration",
                "technical": (
                    "An INSERT policy was found without a WITH CHECK clause. "
                    "Without WITH CHECK, users can insert rows with any user_id, "
                    "including other users' IDs. "
                    f"Policy: {policy_text.strip()[:100]}"
                ),
                "business": (
                    "Users can insert data and claim it belongs to another user. "
                    "This can be used to plant fake data, spam other accounts, "
                    "or bypass application-level ownership checks."
                ),
                "evidence": policy_text.strip()[:150],
                "fix": (
                    "-- Add WITH CHECK to your INSERT policy:\n"
                    "CREATE POLICY \"insert_own\" ON your_table\n"
                    "FOR INSERT WITH CHECK (auth.uid() = user_id);"
                )
            })

    # ── 5. Anon role getting access ───────────────────────────────────────────
    anon_pattern = re.compile(
        r'to\s+anon\b',
        re.IGNORECASE
    )
    anon_matches = list(anon_pattern.finditer(sql_code))
    if anon_matches:
        findings.append({
            "id": "rls_anon_access",
            "name": "RLS Policy Grants Access to Anonymous (Unauthenticated) Users",
            "severity": "high",
            "category": "RLS Misconfiguration",
            "technical": (
                f"Found {len(anon_matches)} policy/policies granting access to the 'anon' role. "
                "The anon role applies to users who are NOT logged in. "
                "This means unauthenticated visitors can access this data."
            ),
            "business": (
                "People who have not logged in can access this table's data. "
                "Unless this is intentional (like a public blog), "
                "this exposes your users' data to the entire internet. "
                "Remove 'TO anon' unless you explicitly want public access."
            ),
            "evidence": f"'TO anon' found {len(anon_matches)} time(s) in policies",
            "fix": (
                "-- Remove anon access unless intentional:\n"
                "-- Change: TO anon\n"
                "-- To:     TO authenticated"
            )
        })

    # ── 6. Privilege escalation risk — sensitive columns ─────────────────────
    sql_no_comments = re.sub(r"/\*.*?\*/", " ", sql_code, flags=re.DOTALL)
    sql_no_comments = re.sub(r"--[^\n]*", "", sql_no_comments)
    has_create_table_sql = bool(re.search(r'\bcreate\s+table\b', sql_no_comments, re.IGNORECASE))
    policy_blocks = re.findall(r'create\s+policy\b[^;]*;', sql_no_comments, re.IGNORECASE | re.DOTALL)
    if policy_blocks and has_create_table_sql:
        # Full schema file: only flag privilege columns inside write-capable policies
        policy_scope = "\n".join(
            blk for blk in policy_blocks
            if re.search(r'\bfor\s+(?:insert|update|all)\b', blk, re.IGNORECASE)
            or not re.search(r'\bfor\s+(?:select|delete)\b', blk, re.IGNORECASE)
        )
    elif policy_blocks:
        # Policy-only snippet: scan the policies themselves (strip `TO role` clause)
        policy_scope = re.sub(r'\bto\s+(?:authenticated|anon|public|service_role)\b', '', "\n".join(policy_blocks), flags=re.IGNORECASE)
    else:
        policy_scope = sql_no_comments

    sensitive_col_pattern = re.compile(
        r'\b(is_premium|is_admin|role|subscription_status|plan|subscription_tier'
        r'|is_superuser|admin|stripe_status|credits|quota)\b',
        re.IGNORECASE
    )
    priv_matches = sensitive_col_pattern.findall(policy_scope)
    if priv_matches:
        unique_cols = list(set(priv_matches))
        findings.append({
            "id": "rls_privilege_column",
            "name": f"Privilege Column(s) Detected in RLS Policy: {', '.join(unique_cols)}",
            "severity": "high",
            "category": "Privilege Escalation Risk",
            "technical": (
                f"Columns that control user privileges detected: {', '.join(unique_cols)}. "
                "If these columns exist on a table where users can write their own rows, "
                "users can escalate their own privileges."
            ),
            "business": (
                f"If '{unique_cols[0]}' is on a table users can edit, "
                "any user can set themselves as premium/admin for free. "
                "Privilege columns must be on a server-only table "
                "with no client write access."
            ),
            "evidence": f"Columns found: {', '.join(unique_cols)}",
            "fix": (
                "-- Move privilege columns to a separate table:\n"
                "CREATE TABLE entitlements (\n"
                "  user_id uuid REFERENCES auth.users,\n"
                "  is_premium boolean DEFAULT false\n"
                ");\n"
                "ALTER TABLE entitlements ENABLE ROW LEVEL SECURITY;\n"
                "-- Only allow SELECT for users, no INSERT/UPDATE from client"
            )
        })

    # ── 7. All good ───────────────────────────────────────────────────────────
    if not findings:
        findings.append({
            "id": "rls_looks_ok",
            "name": "No Obvious RLS Issues Detected",
            "severity": "info",
            "category": "RLS Policy",
            "technical": "No USING(true), WITH CHECK(true), missing enables, or anon access detected.",
            "business": "Your RLS policies look reasonable. Consider a manual review for complex business logic.",
            "evidence": "Passed all automated checks",
            "fix": None
        })

    logger.info(f"RLS analysis complete — {len(findings)} findings")
    return findings


def _get_context(text: str, pos: int, window: int = 200) -> str:
    start = max(0, pos - window // 2)
    end = min(len(text), pos + window // 2)
    return text[start:end]