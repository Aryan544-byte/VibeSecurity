import re
import json
from typing import List, Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)


def analyze_firebase_rules(rules_text: str) -> List[Dict[str, Any]]:
    """
    Analyze Firebase/Firestore security rules.
    Detects open access, missing auth, and common mistakes.
    """
    findings = []

    # ── 1. allow read/write: if true ─────────────────────────────────────────
    open_patterns = [
        (r'allow\s+read\s*,\s*write\s*:\s*if\s+true', "read and write"),
        (r'allow\s+write\s*,\s*read\s*:\s*if\s+true', "read and write"),
        (r'allow\s+read\s*:\s*if\s+true', "read"),
        (r'allow\s+write\s*:\s*if\s+true', "write"),
        (r'allow\s+create\s*:\s*if\s+true', "create"),
        (r'allow\s+update\s*:\s*if\s+true', "update"),
        (r'allow\s+delete\s*:\s*if\s+true', "delete"),
    ]

    for pattern, access_type in open_patterns:
        matches = re.finditer(pattern, rules_text, re.IGNORECASE)
        for match in matches:
            context = _get_context(rules_text, match.start(), 300)
            collection = _extract_collection_name(context)

            findings.append({
                "id": f"firebase_open_{access_type.replace(' ', '_')}",
                "name": f"Firebase Rule Allows {access_type.title()} Without Any Condition",
                "severity": "critical",
                "category": "Firebase Rules Misconfiguration",
                "technical": (
                    f"Rule 'allow {access_type}: if true' detected"
                    + (f" on collection '{collection}'" if collection else "") + ". "
                    "This unconditionally grants access to anyone, "
                    "including unauthenticated users."
                ),
                "business": (
                    f"Anyone in the world can {access_type} "
                    + (f"your '{collection}' collection " if collection else "this collection ")
                    + "with zero authentication. "
                    "This is the most common cause of Firebase data breaches. "
                    "Firebase initially shipped with this as the default "
                    "and it caused thousands of leaks."
                ),
                "evidence": match.group(0),
                "fix": (
                    "// Require authentication at minimum:\n"
                    f"allow {access_type.split(' ')[0]}: if request.auth != null;\n\n"
                    "// Or require user owns the document:\n"
                    f"allow {access_type.split(' ')[0]}: "
                    "if request.auth != null && request.auth.uid == resource.data.userId;"
                )
            })

    # ── 2. No auth check at all ───────────────────────────────────────────────
    has_auth_check = bool(re.search(
        r'request\.auth',
        rules_text,
        re.IGNORECASE
    ))

    has_allow_rules = bool(re.search(
        r'allow\s+(?:read|write|create|update|delete)',
        rules_text,
        re.IGNORECASE
    ))

    if has_allow_rules and not has_auth_check:
        findings.append({
            "id": "firebase_no_auth",
            "name": "Firebase Rules Have No Authentication Checks",
            "severity": "critical",
            "category": "Firebase Rules Misconfiguration",
            "technical": (
                "No 'request.auth' found in any rule. "
                "This means no rule checks whether the user is logged in. "
                "All rules are evaluated without any identity verification."
            ),
            "business": (
                "None of your Firebase rules check if a user is logged in. "
                "This means unauthenticated users — anyone on the internet — "
                "may be able to read or write your database depending on your rules."
            ),
            "evidence": "request.auth not found in rules",
            "fix": (
                "// Add auth check to every rule:\n"
                "allow read, write: if request.auth != null;\n\n"
                "// For user-owned documents:\n"
                "allow read, write: if request.auth.uid == resource.data.userId;"
            )
        })

    # ── 3. Missing ownership check ────────────────────────────────────────────
    auth_checks = re.findall(
        r'request\.auth(?:\.uid)?',
        rules_text
    )
    uid_ownership = re.findall(
        r'request\.auth\.uid\s*==\s*(?:resource\.data\.\w+|userId)',
        rules_text
    )

    if has_auth_check and not uid_ownership:
        findings.append({
            "id": "firebase_no_ownership",
            "name": "Firebase Rules Check Auth But Not Document Ownership",
            "severity": "high",
            "category": "Firebase Rules Misconfiguration",
            "technical": (
                "Rules check request.auth (user is logged in) "
                "but do not check request.auth.uid == resource.data.userId. "
                "This means any authenticated user can read or write any document."
            ),
            "business": (
                "Your rules confirm a user is logged in, but not that they "
                "own the document they are accessing. "
                "User A can read or edit User B's documents just by being logged in. "
                "Add ownership checks to prevent this."
            ),
            "evidence": f"auth checks: {len(auth_checks)}, ownership checks: {len(uid_ownership)}",
            "fix": (
                "// Add ownership validation:\n"
                "allow read, write: if request.auth != null\n"
                "  && request.auth.uid == resource.data.userId;"
            )
        })

    # ── 4. Test mode detection ────────────────────────────────────────────────
    test_mode = re.search(
        r'allow\s+read\s*,\s*write\s*:\s*if\s+request\.time\s*<\s*timestamp',
        rules_text,
        re.IGNORECASE
    )
    if test_mode:
        findings.append({
            "id": "firebase_test_mode",
            "name": "Firebase Test Mode Rules Detected",
            "severity": "critical",
            "category": "Firebase Rules Misconfiguration",
            "technical": (
                "Firebase test mode rule detected: "
                "'allow read, write: if request.time < timestamp...'. "
                "This is the default rule Firebase creates for testing. "
                "It allows full access until a date expires."
            ),
            "business": (
                "Your Firebase is running in test mode. "
                "This means everyone has full read and write access "
                "until the expiry date. "
                "Many apps have shipped to production with this rule active."
            ),
            "evidence": test_mode.group(0),
            "fix": (
                "// Replace test mode rules with proper rules:\n"
                "rules_version = '2';\n"
                "service cloud.firestore {\n"
                "  match /databases/{database}/documents {\n"
                "    match /{document=**} {\n"
                "      allow read, write: if request.auth != null;\n"
                "    }\n"
                "  }\n"
                "}"
            )
        })

    # ── 5. No rules at all ────────────────────────────────────────────────────
    if not has_allow_rules:
        findings.append({
            "id": "firebase_no_rules",
            "name": "No Firebase Security Rules Detected",
            "severity": "critical",
            "category": "Firebase Rules Misconfiguration",
            "technical": (
                "No allow rules found in submitted text. "
                "Either no rules exist or the wrong content was pasted."
            ),
            "business": (
                "Without security rules, Firebase denies all access by default "
                "in production — but if you have not deployed rules, "
                "you may be running with the default test rules which allow everything."
            ),
            "evidence": "No allow statements found",
            "fix": (
                "// Minimum safe rules:\n"
                "rules_version = '2';\n"
                "service cloud.firestore {\n"
                "  match /databases/{database}/documents {\n"
                "    match /users/{userId} {\n"
                "      allow read, write: if request.auth.uid == userId;\n"
                "    }\n"
                "  }\n"
                "}"
            )
        })

    if not findings:
        findings.append({
            "id": "firebase_looks_ok",
            "name": "No Obvious Firebase Rule Issues Detected",
            "severity": "info",
            "category": "Firebase Rules",
            "technical": "No open rules, missing auth, or test mode detected.",
            "business": "Your Firebase rules look reasonable at a basic level.",
            "evidence": "Passed all automated checks",
            "fix": None
        })

    logger.info(f"Firebase analysis complete — {len(findings)} findings")
    return findings


def _get_context(text: str, pos: int, window: int = 300) -> str:
    start = max(0, pos - window // 2)
    end = min(len(text), pos + window // 2)
    return text[start:end]


def _extract_collection_name(context: str) -> str:
    match = re.search(
        r'match\s*/(\w+)/\{',
        context,
        re.IGNORECASE
    )
    if match:
        return match.group(1)
    return ""