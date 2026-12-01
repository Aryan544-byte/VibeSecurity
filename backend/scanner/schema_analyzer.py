import re
from typing import List, Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)

# Columns that control privileges — dangerous on user-editable tables
PRIVILEGE_COLUMNS = [
    "is_premium", "is_admin", "is_superuser", "role", "roles",
    "subscription_status", "subscription_tier", "plan", "plan_type",
    "credits", "quota", "usage_limit", "stripe_status",
    "is_verified", "is_staff", "is_moderator", "access_level",
    "tier", "account_type", "membership",
]

# Columns that hold sensitive personal data
SENSITIVE_COLUMNS = [
    "password", "password_hash", "hashed_password",
    "ssn", "social_security", "tax_id",
    "credit_card", "card_number", "cvv",
    "date_of_birth", "dob", "birthdate",
    "bank_account", "routing_number",
    "private_key", "secret_key", "api_key",
    "phone", "phone_number", "mobile",
]


def _policies_for_table(schema_sql: str, table_name: str) -> List[str]:
    tbl = re.escape(table_name.lower())
    return re.findall(
        rf'create\s+policy\s+(?:"[^"]+"|\w+)\s+on\s+(?:"?\w+"?\.)?"?{tbl}"?\b[^;]*;',
        schema_sql,
        re.IGNORECASE | re.DOTALL,
    )


def _rls_enabled_for_table(schema_sql: str, table_name: str) -> bool:
    tbl = re.escape(table_name.lower())
    return bool(re.search(
        rf'alter\s+table\s+(?:"?\w+"?\.)?"?{tbl}"?\s+enable\s+row\s+level\s+security',
        schema_sql,
        re.IGNORECASE,
    ))


def _table_allows_client_writes(schema_sql: str, table_name: str) -> bool:
    """True unless RLS is enabled on the table and no INSERT/UPDATE/ALL policy exists."""
    if not _rls_enabled_for_table(schema_sql, table_name):
        return True
    for pol in _policies_for_table(schema_sql, table_name):
        if re.search(r'\bfor\s+(?:insert|update|all)\b', pol, re.IGNORECASE):
            return True
        if not re.search(r'\bfor\s+(?:select|delete)\b', pol, re.IGNORECASE):
            return True  # Omitting FOR in Postgres applies to ALL commands
    return False


def _table_enforces_user_id_insert(schema_sql: str, table_name: str) -> bool:
    """True when RLS is enabled and an INSERT/ALL policy checks auth.uid() against user_id."""
    if not _rls_enabled_for_table(schema_sql, table_name):
        return False
    for pol in _policies_for_table(schema_sql, table_name):
        if re.search(r'\bfor\s+(?:insert|all)\b', pol, re.IGNORECASE) or not re.search(r'\bfor\s+(?:select|update|delete)\b', pol, re.IGNORECASE):
            if re.search(r'with\s+check\s*\([^;]*(?:auth\.uid\s*\(\s*\)[^;]*user_id|user_id[^;]*auth\.uid\s*\(\s*\))', pol, re.IGNORECASE | re.DOTALL):
                return True
    return False


def analyze_schema(schema_sql: str) -> List[Dict[str, Any]]:
    """
    Analyze CREATE TABLE SQL and Firebase/Supabase security rules
    for privilege escalation risks, sensitive data, and access control issues.
    """
    findings = []

    # ── Firebase Rules Analysis ───────────────────────────────────────────────
    if _looks_like_firebase_rules(schema_sql):
        findings.extend(_analyze_firebase_rules(schema_sql))
        if not findings:
            findings.append({
                "id": "schema_looks_ok",
                "name": "No Obvious Schema Issues Detected",
                "severity": "info",
                "category": "Schema Analysis",
                "technical": "Firebase rules analyzed — no critical open access patterns detected.",
                "business": "Your Firebase rules look reasonable at a basic level.",
                "evidence": "Passed all automated checks",
                "fix": None
            })
        logger.info(f"Firebase rules analysis complete — {len(findings)} findings")
        return findings

    # ── SQL Schema Analysis ───────────────────────────────────────────────────
    tables = _parse_tables(schema_sql)

    for table_name, columns in tables.items():
        col_names_lower = [c.lower() for c in columns]

        # ── 1. Privilege columns on user tables ───────────────────────────────
        found_priv_cols = [
            col for col in PRIVILEGE_COLUMNS
            if col in col_names_lower
        ]

        if found_priv_cols and _table_allows_client_writes(schema_sql, table_name):
            is_user_table = any(
                name in table_name.lower()
                for name in ["profile", "user", "account", "member", "customer"]
            ) or "user_id" in col_names_lower or "auth_id" in col_names_lower

            if is_user_table:
                severity = "critical"
                business_msg = (
                    f"Any user can give themselves "
                    f"'{found_priv_cols[0]}' = true for free. "
                    "This means free users can unlock paid features, "
                    "regular users can become admins, and your entire "
                    "access control system can be bypassed in seconds."
                )
            else:
                severity = "high"
                business_msg = (
                    f"Privilege column(s) '{', '.join(found_priv_cols)}' detected. "
                    "Verify this table cannot be written to by regular users."
                )

            findings.append({
                "id": f"schema_privilege_{table_name}",
                "name": f"Privilege Column(s) on Table '{table_name}': {', '.join(found_priv_cols)}",
                "severity": severity,
                "category": "Privilege Escalation Risk",
                "technical": (
                    f"Table '{table_name}' contains columns that control user privileges: "
                    f"{', '.join(found_priv_cols)}. "
                    "If this table has RLS INSERT or UPDATE policies for the "
                    "authenticated role, users can modify their own privilege columns."
                ),
                "business": business_msg,
                "evidence": f"Table: {table_name}, Privilege columns: {', '.join(found_priv_cols)}",
                "fix": (
                    f"-- Move privilege columns to a separate server-only table:\n"
                    f"CREATE TABLE entitlements (\n"
                    f"  user_id uuid REFERENCES auth.users NOT NULL,\n"
                    f"  is_premium boolean DEFAULT false,\n"
                    f"  updated_at timestamptz DEFAULT now()\n"
                    f");\n"
                    f"ALTER TABLE entitlements ENABLE ROW LEVEL SECURITY;\n"
                    f"-- Only SELECT policy for users — no INSERT/UPDATE from client\n"
                    f"CREATE POLICY \"read_own_entitlements\" ON entitlements\n"
                    f"FOR SELECT USING (auth.uid() = user_id);"
                )
            })

        # ── 2. Sensitive columns without encryption note ───────────────────────
        found_sensitive = [
            col for col in SENSITIVE_COLUMNS
            if col in col_names_lower
        ]

        if found_sensitive:
            findings.append({
                "id": f"schema_sensitive_{table_name}",
                "name": f"Sensitive Column(s) in Table '{table_name}': {', '.join(found_sensitive)}",
                "severity": "high",
                "category": "Sensitive Data Storage Risk",
                "technical": (
                    f"Table '{table_name}' stores sensitive data in columns: "
                    f"{', '.join(found_sensitive)}. "
                    "Verify these are properly encrypted at rest and "
                    "never exposed via API without strict RLS."
                ),
                "business": (
                    f"Your database stores sensitive user data "
                    f"({', '.join(found_sensitive)}) in table '{table_name}'. "
                    "If RLS is misconfigured on this table, this data is "
                    "directly exposed. Ensure strict access controls."
                ),
                "evidence": f"Table: {table_name}, Sensitive columns: {', '.join(found_sensitive)}",
                "fix": (
                    "-- Ensure strict RLS on sensitive tables:\n"
                    f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;\n"
                    "-- Never expose sensitive columns in SELECT *\n"
                    "-- Use column-level security or views to limit exposure"
                )
            })

        # ── 3. Missing user_id foreign key ────────────────────────────────────
        has_user_ref = any(
            ref in col_names_lower
            for ref in ["user_id", "auth_id", "owner_id", "created_by"]
        )

        is_data_table = len(columns) > 3 and table_name.lower() not in [
            "schema_migrations", "migrations", "audit_log",
            "system_settings", "config"
        ]

        if is_data_table and not has_user_ref and "auth.users" not in schema_sql.lower():
            findings.append({
                "id": f"schema_no_owner_{table_name}",
                "name": f"Table '{table_name}' Has No User Ownership Column",
                "severity": "medium",
                "category": "Data Ownership Risk",
                "technical": (
                    f"Table '{table_name}' has no user_id, auth_id, or owner_id column. "
                    "Without an ownership column, RLS policies cannot filter "
                    "rows by user, making it impossible to enforce data isolation."
                ),
                "business": (
                    f"Without an ownership column, your '{table_name}' table "
                    "cannot be secured per-user. All users would see all rows. "
                    "Add a user_id column referencing auth.users."
                ),
                "evidence": f"Columns in '{table_name}': {', '.join(columns[:8])}",
                "fix": (
                    f"-- Add ownership column:\n"
                    f"ALTER TABLE {table_name}\n"
                    f"ADD COLUMN user_id uuid REFERENCES auth.users(id) NOT NULL;"
                )
            })

        # ── 4. NEW: User-controlled user_id in INSERT (potential impersonation) ──
        if "user_id" in col_names_lower:
            # Check if there's no default/generated value for user_id
            schema_lower = schema_sql.lower()
            table_block_match = re.search(
                rf'create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\w+\.)?{re.escape(table_name.lower())}\s*\(([^;]+)',
                schema_lower, re.IGNORECASE | re.DOTALL
            )
            if table_block_match:
                table_block = table_block_match.group(1)
                # Check if user_id has a DEFAULT using auth.uid()
                uid_default = bool(re.search(r'user_id[^,\n]*default[^,\n]*auth\.uid', table_block))
                if not uid_default and not _table_enforces_user_id_insert(schema_sql, table_name):
                    findings.append({
                        "id": f"schema_user_id_no_default_{table_name}",
                        "name": f"Table '{table_name}': user_id Column Has No auth.uid() Default",
                        "severity": "high",
                        "category": "Data Integrity / Impersonation Risk",
                        "technical": (
                            f"Table '{table_name}' has a user_id column but no DEFAULT (auth.uid()). "
                            "If INSERT is allowed from the client without a RLS policy enforcing user_id = auth.uid(), "
                            "users can insert rows with any user_id — impersonating other users."
                        ),
                        "business": (
                            "Without enforcing user_id = auth.uid() on INSERT, "
                            "a user can create data records attributed to any other user. "
                            "Add a DEFAULT and RLS INSERT policy to prevent this."
                        ),
                        "evidence": f"user_id column in '{table_name}' without auth.uid() default",
                        "fix": (
                            f"-- Option 1: Add DEFAULT to column:\n"
                            f"ALTER TABLE {table_name}\n"
                            f"ALTER COLUMN user_id SET DEFAULT auth.uid();\n\n"
                            f"-- Option 2: Enforce via RLS INSERT policy:\n"
                            f"CREATE POLICY \"insert_own_rows\" ON {table_name}\n"
                            f"FOR INSERT WITH CHECK (auth.uid() = user_id);"
                        )
                    })

    # ── 5. NEW: Check for RLS enable statements ────────────────────────────────
    _check_rls_enabled(schema_sql, tables, findings)

    # ── 6. NEW: Advanced schema security (storage, FK, realtime, DEFINER, anon) ──
    _check_advanced_schema_security(schema_sql, findings)

    if not findings:
        findings.append({
            "id": "schema_looks_ok",
            "name": "No Obvious Schema Issues Detected",
            "severity": "info",
            "category": "Schema Analysis",
            "technical": "No privilege columns on user tables or missing ownership columns detected.",
            "business": "Your schema structure looks reasonable at a basic level.",
            "evidence": "Passed all automated checks",
            "fix": None
        })

    logger.info(f"Schema analysis complete — {len(findings)} findings")
    return findings


def _check_rls_enabled(schema_sql: str, tables: dict, findings: list):
    """Check if tables have RLS enabled in the schema."""
    sql_lower = schema_sql.lower()
    for table_name in tables:
        has_rls = bool(re.search(
            rf'alter\s+table\s+(?:\w+\.)?{re.escape(table_name.lower())}\s+enable\s+row\s+level\s+security',
            sql_lower
        ))
        if not has_rls and len(tables[table_name]) > 2:
            col_names_lower = [c.lower() for c in tables[table_name]]
            is_user_table = (
                any(name in table_name.lower() for name in ["profile", "user", "account", "member", "order", "payment", "subscription"]) or
                "user_id" in col_names_lower
            )
            if is_user_table:
                findings.append({
                    "id": f"schema_rls_not_enabled_{table_name}",
                    "name": f"RLS Not Enabled on Table '{table_name}'",
                    "severity": "critical",
                    "category": "Missing Row Level Security",
                    "technical": (
                        f"No 'ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY' found in schema. "
                        "Without RLS, the Supabase API grants full access to this table to anyone "
                        "with the anon or authenticated key."
                    ),
                    "business": (
                        f"Table '{table_name}' is fully readable and writable by any user with your public URL. "
                        "This is the most common Supabase breach pattern — scrapers download entire user tables "
                        "in minutes. Enable RLS immediately."
                    ),
                    "evidence": f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY not found",
                    "fix": (
                        f"-- Add to your migration or run in Supabase SQL editor:\n"
                        f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;\n\n"
                        f"-- Then add appropriate policies:\n"
                        f"CREATE POLICY \"users_see_own_rows\" ON {table_name}\n"
                        f"FOR SELECT USING (auth.uid() = user_id);"
                    )
                })


def _check_advanced_schema_security(schema_sql: str, findings: list):
    """Run advanced security checks on schema SQL."""
    sql_lower = schema_sql.lower()

    # ── 18. Supabase USING (true) Exploit ──────────────────────────────────────
    using_true_matches = re.findall(
        r'create\s+policy\s+(?:"[^"]+"|[\w_]+)\s+on\s+([a-zA-Z0-9_\.]+)\s+[^;]*(?:using|with\s+check)\s*\(\s*true\s*\)',
        sql_lower
    )
    for table_name in using_true_matches:
        if table_name != 'storage.objects':  # Handled separately below
            findings.append({
                "id": f"schema_using_true_exploit_{table_name}",
                "name": f"RLS Policy on '{table_name}' Uses USING (true) — Table is Public",
                "severity": "critical",
                "category": "Supabase RLS Exploit",
                "technical": (
                    f"Found a policy on table '{table_name}' with USING (true) or WITH CHECK (true). "
                    "This completely disables Row Level Security for the specified operations, "
                    "allowing any user (authenticated or anonymous) to access all rows."
                ),
                "business": (
                    f"Your '{table_name}' table is fully open to the public because of a lazy RLS policy. "
                    "AI coding assistants often suggest USING (true) to fix access denied errors. "
                    "This is a massive data leak. Add proper auth.uid() checks."
                ),
                "evidence": f"CREATE POLICY ... ON {table_name} ... USING (true)",
                "fix": (
                    f"-- Replace USING (true) with an ownership check:\n"
                    f"DROP POLICY IF EXISTS \"policy_name\" ON {table_name};\n"
                    f"CREATE POLICY \"user_access\" ON {table_name}\n"
                    f"FOR ALL USING (auth.uid() = user_id);"
                )
            })

    # ── 19. Supabase Storage bucket — no auth check ───────────────────────────
    storage_policy_match = re.search(
        r'create\s+policy[^;]*storage\.[^;]*allow[^;]*;\s*\n?',
        sql_lower
    )
    # Simpler: check for storage objects table policies without auth
    storage_no_auth = bool(re.search(
        r'on\s+storage\.objects[^;]*using\s*\(\s*true\s*\)',
        sql_lower
    ))
    if storage_no_auth:
        findings.append({
            "id": "supabase_storage_open",
            "name": "Supabase Storage Policy Allows Access Without Authentication",
            "severity": "critical",
            "category": "Unauthorized Storage Access",
            "technical": (
                "A storage.objects policy using USING(true) was found, "
                "allowing unauthenticated access to all files in the bucket."
            ),
            "business": (
                "Your file storage is completely open. Anyone can download, list, or modify "
                "all uploaded files — user avatars, invoices, medical records, private documents. "
                "Add auth.uid() checks to your storage policies."
            ),
            "evidence": "storage.objects policy with USING(true) found",
            "fix": (
                "-- Restrict storage to authenticated users:\n"
                "CREATE POLICY \"authenticated_read\" ON storage.objects\n"
                "FOR SELECT USING (auth.role() = 'authenticated');\n\n"
                "-- For user-owned files:\n"
                "CREATE POLICY \"owner_access\" ON storage.objects\n"
                "FOR ALL USING (auth.uid()::text = (storage.foldername(name))[1]);"
            )
        })

    # ── 20. Missing UPDATE/DELETE ownership policy ─────────────────────────────
    # Look for tables that have SELECT policies but are missing UPDATE/DELETE
    select_policies = re.findall(r'for\s+select\b', sql_lower)
    update_policies = re.findall(r'for\s+(?:update|delete)\b', sql_lower)
    all_policies = re.findall(r'for\s+all\b', sql_lower)
    policy_targets = [
        t.strip('"').lower()
        for t in re.findall(r'create\s+policy\s+(?:"[^"]+"|\w+)\s+on\s+([a-zA-Z0-9_."]+)', sql_lower)
    ]
    only_realtime_broadcast = bool(policy_targets) and all(t == "realtime.messages" for t in policy_targets)

    if select_policies and not update_policies and not all_policies and not only_realtime_broadcast:
        findings.append({
            "id": "schema_missing_update_delete_policy",
            "name": "SELECT Policy Found But No UPDATE/DELETE Ownership Policy",
            "severity": "critical",
            "category": "Missing Access Control",
            "technical": (
                f"Found {len(select_policies)} SELECT policy/policies but no UPDATE or DELETE policies. "
                "Without explicit UPDATE/DELETE policies, any authenticated user can modify or delete any row."
            ),
            "business": (
                "Users can update or delete records that belong to other users. "
                "User A can delete User B's posts, orders, or account data. "
                "Add explicit UPDATE and DELETE policies with auth.uid() = user_id checks."
            ),
            "evidence": f"{len(select_policies)} SELECT policies, 0 UPDATE/DELETE policies",
            "fix": (
                "-- Add UPDATE ownership policy:\n"
                "CREATE POLICY \"users_update_own\" ON your_table\n"
                "FOR UPDATE USING (auth.uid() = user_id)\n"
                "WITH CHECK (auth.uid() = user_id);\n\n"
                "-- Add DELETE ownership policy:\n"
                "CREATE POLICY \"users_delete_own\" ON your_table\n"
                "FOR DELETE USING (auth.uid() = user_id);"
            )
        })

    # ── 21. SECURITY DEFINER functions without input validation ───────────────
    sec_definer_matches = re.findall(
        r'create\s+(?:or\s+replace\s+)?function\s+(\w+)[^;]*security\s+definer',
        sql_lower
    )
    if sec_definer_matches:
        # Check if there's any input validation (check constraints, if statements)
        for func_name in sec_definer_matches:
            findings.append({
                "id": f"schema_security_definer_{func_name}",
                "name": f"SECURITY DEFINER Function '{func_name}' — Elevated Privilege Risk",
                "severity": "high",
                "category": "Privilege Escalation Risk",
                "technical": (
                    f"Function '{func_name}' uses SECURITY DEFINER, which means it runs with the "
                    "privileges of the function owner (usually superuser) rather than the caller. "
                    "SQL injection or missing input validation in this function = full DB compromise."
                ),
                "business": (
                    f"The function '{func_name}' runs as a superuser regardless of who calls it. "
                    "If an attacker can manipulate the inputs to this function (e.g., via SQL injection), "
                    "they get full administrative database access. "
                    "Validate all inputs strictly and use SECURITY INVOKER where possible."
                ),
                "evidence": f"SECURITY DEFINER function: {func_name}",
                "fix": (
                    f"-- Option 1: Switch to SECURITY INVOKER (recommended if possible):\n"
                    f"CREATE FUNCTION {func_name}(...) SECURITY INVOKER AS $$...$$;\n\n"
                    "-- Option 2: If DEFINER is required, validate inputs strictly:\n"
                    "-- Add: IF input IS NULL OR length(input) > 100 THEN RAISE EXCEPTION ...; END IF;"
                )
            })

    # ── 22. auth.users granted to anon role ────────────────────────────────────
    auth_users_anon = bool(re.search(
        r'grant\s+(?:select|all)[^;]*on\s+auth\.users[^;]*to\s+(?:anon|public)',
        sql_lower
    ))
    if auth_users_anon:
        findings.append({
            "id": "schema_auth_users_anon_access",
            "name": "auth.users Table Granted to Anonymous Role — All User Emails Exposed",
            "severity": "critical",
            "category": "Unauthorized Data Access",
            "technical": (
                "A GRANT statement gives SELECT or ALL access to auth.users for the anon or public role. "
                "The auth.users table contains all user emails, metadata, and auth information."
            ),
            "business": (
                "Every unauthenticated visitor can query and download your entire user database "
                "including all email addresses, sign-up dates, and provider metadata. "
                "This is a severe privacy breach and violates GDPR. Revoke this grant immediately."
            ),
            "evidence": "GRANT on auth.users to anon/public role detected",
            "fix": (
                "-- Revoke the grant:\n"
                "REVOKE ALL ON auth.users FROM anon;\n"
                "REVOKE ALL ON auth.users FROM public;\n\n"
                "-- The auth schema should never be directly accessible to client roles."
            )
        })

    # ── 23. Realtime subscriptions on sensitive tables ─────────────────────────
    realtime_patterns = re.findall(
        r'supabase_realtime[^;]*publication[^;]*(\w+)',
        sql_lower
    )
    # Also check for ALTER PUBLICATION ADD TABLE with sensitive table names
    realtime_tables = re.findall(
        r'alter\s+publication\s+supabase_realtime\s+add\s+table\s+(\w+)',
        sql_lower
    )
    sensitive_table_keywords = ['user', 'profile', 'payment', 'order', 'subscription', 'secret', 'private', 'token']
    for table in realtime_tables:
        if any(kw in table.lower() for kw in sensitive_table_keywords):
            findings.append({
                "id": f"schema_realtime_sensitive_{table}",
                "name": f"Realtime Enabled on Sensitive Table '{table}' — Data Broadcast Risk",
                "severity": "high",
                "category": "Data Broadcast Security",
                "technical": (
                    f"Table '{table}' is added to the supabase_realtime publication. "
                    "If RLS is not properly configured on this table's realtime access, "
                    "all changes to this table are broadcast to all connected clients."
                ),
                "business": (
                    f"Every user subscribed to realtime can receive updates from '{table}', "
                    "potentially seeing other users' data in real-time as it changes. "
                    "Ensure RLS policies also restrict realtime subscriptions, not just REST queries."
                ),
                "evidence": f"ALTER PUBLICATION supabase_realtime ADD TABLE {table}",
                "fix": (
                    f"-- Ensure RLS is enabled and policies restrict realtime access:\n"
                    f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;\n\n"
                    "-- Test: a user should only receive realtime events for their own rows.\n"
                    "-- Supabase applies the SELECT RLS policy to realtime subscriptions."
                )
            })

    # ── 24. Missing Foreign Key constraints ────────────────────────────────────
    tables_with_user_id = re.findall(
        r'create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\w+\.)?(\w+)',
        sql_lower
    )
    fk_definitions = re.findall(r'references\s+\w+', sql_lower)
    user_id_cols = re.findall(r'user_id\s+uuid', sql_lower)

    if user_id_cols and not fk_definitions:
        findings.append({
            "id": "schema_missing_foreign_keys",
            "name": "user_id Columns Without REFERENCES Constraint",
            "severity": "medium",
            "category": "Data Integrity Risk",
            "technical": (
                f"Found {len(user_id_cols)} user_id column(s) without REFERENCES auth.users foreign key constraint. "
                "Without FK constraints, orphaned rows can exist after user deletion, "
                "and invalid user_id values can be inserted."
            ),
            "business": (
                "Without foreign key constraints, your database can accumulate orphaned records "
                "after users delete their accounts (potential privacy issue), "
                "and attackers may insert rows with fake user IDs to bypass ownership checks. "
                "Add REFERENCES auth.users(id) ON DELETE CASCADE."
            ),
            "evidence": f"{len(user_id_cols)} user_id columns, 0 REFERENCES constraints found",
            "fix": (
                "-- Add foreign key to user_id columns:\n"
                "user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE NOT NULL\n\n"
                "-- Or add after table creation:\n"
                "ALTER TABLE your_table\n"
                "ADD CONSTRAINT fk_user_id FOREIGN KEY (user_id)\n"
                "REFERENCES auth.users(id) ON DELETE CASCADE;"
            )
        })



def _looks_like_firebase_rules(text: str) -> bool:
    """Detect if input is Firebase Security Rules format."""
    return bool(re.search(r'rules_version|match\s*/databases|allow\s+read|allow\s+write|firestore', text, re.IGNORECASE))


def _analyze_firebase_rules(rules_text: str) -> List[Dict[str, Any]]:
    """Analyze Firebase Security Rules for dangerous patterns."""
    findings = []
    text_lower = rules_text.lower()

    # ── Wildcard open access: allow read, write: if true ─────────────────────
    open_read_write = re.findall(
        r'allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true',
        text_lower
    )
    if open_read_write:
        findings.append({
            "id": "firebase_open_read_write",
            "name": "Firebase Rules Allow Read/Write: if true — Entire Database Open",
            "severity": "critical",
            "category": "Missing Access Control",
            "technical": (
                f"Found {len(open_read_write)} rule(s) with 'allow read/write: if true'. "
                "This grants full, unauthenticated read and write access to these collections. "
                "Anyone on the internet can read, modify, or delete all data."
            ),
            "business": (
                "Your Firebase database is completely open to the public. "
                "Anyone can read all your user data, delete it, or corrupt it. "
                "This is the #1 Firebase security mistake. "
                "Change 'if true' to 'if request.auth != null' at minimum."
            ),
            "evidence": f"Found patterns: {open_read_write[:3]}",
            "fix": (
                "// WRONG:\n"
                "// allow read, write: if true;\n\n"
                "// RIGHT — require authentication at minimum:\n"
                "allow read, write: if request.auth != null;\n\n"
                "// BETTER — require ownership:\n"
                "allow read, write: if request.auth.uid == resource.data.userId;"
            )
        })

    # ── Allow read without auth ────────────────────────────────────────────────
    open_read_only = re.findall(
        r'allow\s+read\s*:\s*if\s+true',
        text_lower
    )
    if open_read_only and not open_read_write:
        findings.append({
            "id": "firebase_open_read",
            "name": "Firebase Rules Allow Read: if true — Data Publicly Readable",
            "severity": "high",
            "category": "Unauthorized Data Access",
            "technical": (
                f"Found {len(open_read_only)} 'allow read: if true' rule(s). "
                "Any unauthenticated user can read all documents in these collections."
            ),
            "business": (
                "All data in affected collections is publicly readable without any login. "
                "User emails, private messages, payment records, etc. can be downloaded by anyone."
            ),
            "evidence": f"Open read rules found: {len(open_read_only)}",
            "fix": (
                "// Replace:\n"
                "// allow read: if true;\n\n"
                "// With auth check:\n"
                "allow read: if request.auth != null;\n\n"
                "// Or ownership check:\n"
                "allow read: if request.auth.uid == resource.data.userId;"
            )
        })

    # ── Missing auth check on write ────────────────────────────────────────────
    open_write_only = re.findall(
        r'allow\s+(?:write|create|update|delete)\s*:\s*if\s+true',
        text_lower
    )
    if open_write_only and not open_read_write:
        findings.append({
            "id": "firebase_open_write",
            "name": "Firebase Rules Allow Write Without Authentication",
            "severity": "critical",
            "category": "Unauthorized Write Access",
            "technical": (
                f"Found {len(open_write_only)} write rules with 'if true'. "
                "Any unauthenticated user can create, modify, or delete documents."
            ),
            "business": (
                "Anyone can write to your database without logging in. "
                "Attackers can spam data, delete records, corrupt your database, "
                "or use it as free storage. Add authentication requirements immediately."
            ),
            "evidence": f"Open write rules: {open_write_only[:3]}",
            "fix": (
                "// Require authentication for all writes:\n"
                "allow write: if request.auth != null;\n\n"
                "// Require ownership for updates/deletes:\n"
                "allow update, delete: if request.auth.uid == resource.data.userId;"
            )
        })

    # ── No auth.uid() ownership check ─────────────────────────────────────────
    has_auth_uid = bool(re.search(r'request\.auth\.uid|auth\.uid', text_lower))
    has_auth_check = bool(re.search(r'request\.auth\s*!=\s*null|request\.auth\s*!==\s*null', text_lower))
    has_any_allow = bool(re.search(r'allow\s+\w+', text_lower))

    if has_any_allow and not has_auth_uid and not open_read_write:
        findings.append({
            "id": "firebase_no_uid_check",
            "name": "Firebase Rules Do Not Check User Ownership (request.auth.uid)",
            "severity": "high",
            "category": "Insecure Access Control",
            "technical": (
                "Firebase rules found but no request.auth.uid ownership check detected. "
                "Authentication may be required, but any logged-in user can access any other user's data."
            ),
            "business": (
                "Even if authentication is required, any logged-in user can read or modify "
                "any other user's documents. User A can access User B's private data. "
                "Add ownership checks: request.auth.uid == resource.data.userId"
            ),
            "evidence": "No request.auth.uid check found in rules",
            "fix": (
                "// Add ownership check to all user-specific data:\n"
                "match /users/{userId} {\n"
                "  allow read, write: if request.auth.uid == userId;\n"
                "}\n\n"
                "match /posts/{postId} {\n"
                "  allow read: if request.auth != null;\n"
                "  allow write: if request.auth.uid == resource.data.authorId;\n"
                "}"
            )
        })

    return findings


def _parse_tables(sql: str) -> dict:
    """Parse CREATE TABLE statements and extract column names."""
    tables = {}

    table_pattern = re.compile(
        r'CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?'
        r'(?:"?(\w+)"?\.)?\"?(\w+)\"?\s*\(([^;]+)\)',
        re.IGNORECASE | re.DOTALL
    )

    for match in table_pattern.finditer(sql):
        table_name = match.group(2)
        columns_block = match.group(3)

        columns = _parse_columns(columns_block)
        tables[table_name] = columns

    return tables


def _parse_columns(columns_block: str) -> List[str]:
    """Extract column names from a CREATE TABLE body."""
    columns = []
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    for ch in columns_block:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))

    for part in parts:
        for line in part.splitlines():
            line = line.strip()
            if not line or line.startswith("--"):
                continue
            if re.match(
                r'^(PRIMARY KEY|FOREIGN KEY|UNIQUE|CHECK|CONSTRAINT|INDEX)',
                line, re.IGNORECASE
            ):
                break
            col_match = re.match(r'^\"?(\w+)\"?\s+\w+', line)
            if col_match:
                columns.append(col_match.group(1).lower())
            break

    return columns