"""
VibeSecurity AI Vulnerability Knowledge Base — Core Memory
=========================================================
Stores, indexes, and retrieves known vulnerabilities using TF-IDF vector
embeddings for semantic search and compiled regex detection signatures
against code, URLs, HTTP headers, and software dependencies.

Uses Python standard library only.
"""

import collections
import datetime
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import time
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

_STOP_WORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has",
    "have", "in", "is", "it", "its", "of", "on", "or", "that", "the", "this",
    "to", "was", "were", "will", "with", "via", "into", "when", "where",
    "which", "can", "may", "not", "no", "if", "use", "used", "using",
})

_SEVERITY_WEIGHTS = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def _utc_now_iso() -> str:
    """Return the current UTC timestamp as an ISO-8601 string."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _tokenize(text: str) -> List[str]:
    """Tokenize text into normalized terms, splitting camelCase and snake_case."""
    if not text:
        return []
    # Split camelCase boundaries before lowercasing
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    raw_tokens = re.findall(r"[a-zA-Z0-9_$\.-]{2,}", expanded.lower())
    tokens: List[str] = []
    for tok in raw_tokens:
        cleaned = tok.strip(".-_")
        if len(cleaned) >= 2 and cleaned not in _STOP_WORDS:
            tokens.append(cleaned)
        # Also emit sub-parts for snake_case / dot / hyphenated identifiers
        if any(sep in tok for sep in ("_", "-", ".")):
            for part in re.split(r"[_.-]+", tok):
                if len(part) >= 2 and part not in _STOP_WORDS and part != cleaned:
                    tokens.append(part)
    return tokens


def _cosine_similarity(vec_a: Dict[str, float], vec_b: Dict[str, float]) -> float:
    """Compute cosine similarity between two unit-normalized sparse vectors."""
    if not vec_a or not vec_b:
        return 0.0
    if len(vec_a) > len(vec_b):
        vec_a, vec_b = vec_b, vec_a
    dot = 0.0
    for term, weight in vec_a.items():
        other = vec_b.get(term)
        if other is not None:
            dot += weight * other
    return max(0.0, min(1.0, dot))


def _normalize_vector(vec: Dict[str, float]) -> Dict[str, float]:
    """L2-normalize a sparse vector in place and return it."""
    norm = math.sqrt(sum(v * v for v in vec.values()))
    if norm <= 0.0:
        return {}
    return {k: round(v / norm, 6) for k, v in vec.items()}


def _safe_json_loads(raw: Optional[str], default):
    """Safely parse JSON text, returning default on failure."""
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def _normalize_cwe(cwe_id: Optional[str]) -> str:
    """Normalize CWE identifiers to 'CWE-<num>' form when possible."""
    if not cwe_id:
        return ""
    val = str(cwe_id).strip().upper()
    if val.isdigit():
        return f"CWE-{val}"
    return val


def _extract_snippet(text: str, match: re.Match, radius: int = 80) -> str:
    """Extract a concise evidence snippet around a regex match."""
    start = max(0, match.start() - radius // 2)
    end = min(len(text), match.end() + radius // 2)
    snippet = text[start:end].replace("\r", " ").replace("\n", " ").strip()
    if start > 0:
        snippet = "..." + snippet
    if end < len(text):
        snippet = snippet + "..."
    return snippet[:240]


class VulnKnowledgeBase:
    """Persistent SQLite + TF-IDF vulnerability knowledge base and signature scanner."""

    def __init__(self, db_path: str = None, data_dir: str = None):
        if db_path is None:
            base_dir = data_dir or os.path.dirname(os.path.abspath(__file__))
            db_path = os.path.join(base_dir, "vuln_kb.db")
        self.db_path = db_path
        parent_dir = os.path.dirname(os.path.abspath(self.db_path))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

        self._idf: Dict[str, float] = {}
        self._doc_count: int = 0
        self._compiled_signatures: List[Tuple[dict, List[re.Pattern]]] = []

        self.initialize_db()

    # ------------------------------------------------------------------
    # Database initialization & caching
    # ------------------------------------------------------------------
    class _ConnCtx:
        def __init__(self, db_path: str):
            self.db_path = db_path
            self.conn: Optional[sqlite3.Connection] = None

        def __enter__(self) -> sqlite3.Connection:
            self.conn = sqlite3.connect(self.db_path, timeout=30.0)
            self.conn.row_factory = sqlite3.Row
            return self.conn

        def __exit__(self, exc_type, exc_val, exc_tb) -> None:
            if self.conn is not None:
                try:
                    if exc_type is None:
                        self.conn.commit()
                    else:
                        self.conn.rollback()
                finally:
                    self.conn.close()

    def _connect(self) -> "_ConnCtx":
        return self._ConnCtx(self.db_path)

    def initialize_db(self) -> None:
        """Create schema if missing, seed initial patterns if empty, and warm caches."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id TEXT PRIMARY KEY,
                    cve_id TEXT,
                    cwe_id TEXT,
                    title TEXT,
                    description TEXT,
                    severity TEXT,
                    attack_vector TEXT,
                    affected_software TEXT,
                    exploit_code_pattern TEXT,
                    remediation TEXT,
                    detection_signature TEXT,
                    source TEXT,
                    confidence REAL,
                    first_seen TEXT,
                    last_seen TEXT,
                    times_seen INTEGER,
                    tags TEXT,
                    tfidf_vector TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vuln_cwe ON vulnerabilities(cwe_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(severity)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vuln_last_seen ON vulnerabilities(last_seen)"
            )
            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM vulnerabilities"
            ).fetchone()
            total = count_row["cnt"] if count_row else 0

        if total == 0:
            self._seed_initial_data()
        else:
            self._sync_updated_seed_signatures()
            self._rebuild_indexes()

    def _sync_updated_seed_signatures(self) -> None:
        """Ensure known over-broad legacy seed signatures in an existing DB are refreshed."""
        updated = {
            "KB-XSS-007": r"""(?<!innerHTML=')(?<!innerHTML=")(?<!innerHTML=`)(?:<\s*script\b[^>]*>(?!<\\/script>)|<\s*(?:img|svg|body|iframe)\b[^>]*\bon(?:error|load|mouseover|focus)\s*=)""",
            "KB-CRYPTO-001": r"""(?:token|secret|password|otp|reset|nonce|csrf|session_?id|api_?key)[^;\n]{0,80}Math\.random\s*\(\s*\)|Math\.random\s*\(\s*\)[^;\n]{0,80}(?:token|secret|password|otp|reset|nonce|csrf|session_?id|api_?key)""",
            "KB-PROTO-001": r"""(?:\[\s*['"]__proto__['"]\s*\]\s*=|\.__proto__\s*=|['"]__proto__['"]\s*:|constructor\s*\[\s*['"]prototype['"]\s*\]\s*=|constructor\.prototype\s*\[[^\]]+\]\s*=)""",
            "KB-MISC-008": r"""\A(?![\s\S]*Strict-Transport-Security:)[\s\S]*HTTP/""",
            "KB-CLICK-001": r"""\A(?![\s\S]*(?:X-Frame-Options:|frame-ancestors))[\s\S]*Content-Type:\s*text/html""",
            "KB-MISC-009": r"""\A(?![\s\S]*Content-Security-Policy:)[\s\S]*Content-Type:\s*text/html""",
            "KB-MISC-010": r"""Content-Security-Policy:(?:[^\r\n]*;\s*)?(?:script-src|default-src)\b[^;\r\n]*'(?:unsafe-inline|unsafe-eval)'""",
            "KB-MISC-011": r"""\A(?![\s\S]*X-Content-Type-Options:\s*nosniff)[\s\S]*Content-Type:""",
        }
        with self._connect() as conn:
            for vid, sig in updated.items():
                conn.execute(
                    "UPDATE vulnerabilities SET detection_signature = ? WHERE id = ?",
                    (sig, vid),
                )

    def _rebuild_indexes(self) -> None:
        """Rebuild in-memory IDF weights and compiled regex signature cache."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM vulnerabilities").fetchall()

        self._doc_count = len(rows)
        df_counter: collections.Counter = collections.Counter()
        docs_tokens: List[Tuple[str, List[str]]] = []
        compiled: List[Tuple[dict, List[re.Pattern]]] = []

        for row in rows:
            record = self._row_to_dict(row)
            text = self._build_index_text(record)
            tokens = _tokenize(text)
            docs_tokens.append((record["id"], tokens))
            for term in set(tokens):
                df_counter[term] += 1

            patterns = self._compile_record_patterns(record)
            if patterns:
                compiled.append((record, patterns))

        self._idf = {
            term: math.log((self._doc_count + 1.0) / (df + 1.0)) + 1.0
            for term, df in df_counter.items()
        }
        self._compiled_signatures = compiled

        # Persist refreshed TF-IDF vectors so stored vectors stay aligned with IDF
        if docs_tokens:
            updates = []
            for vuln_id, tokens in docs_tokens:
                vec = self._compute_tfidf_vector(tokens)
                updates.append((json.dumps(vec), vuln_id))
            with self._connect() as conn:
                conn.executemany(
                    "UPDATE vulnerabilities SET tfidf_vector = ? WHERE id = ?",
                    updates,
                )

    def _compile_record_patterns(self, record: dict) -> List[re.Pattern]:
        """Compile detection_signature and exploit_code_pattern safely."""
        compiled: List[re.Pattern] = []
        seen_raw = set()
        for field in ("detection_signature", "exploit_code_pattern"):
            raw = record.get(field)
            if not raw or not isinstance(raw, str):
                continue
            raw = raw.strip()
            if not raw or raw in seen_raw:
                continue
            seen_raw.add(raw)
            try:
                compiled.append(re.compile(raw, re.IGNORECASE | re.MULTILINE))
            except re.error as exc:
                logger.warning(
                    "Invalid regex in %s for %s: %s (%s)",
                    field,
                    record.get("id"),
                    raw,
                    exc,
                )
        return compiled

    def _build_index_text(self, record: dict) -> str:
        """Combine searchable text fields of a vulnerability record."""
        tags = record.get("tags") or []
        if isinstance(tags, list):
            tags_str = " ".join(str(t) for t in tags)
        else:
            tags_str = str(tags)
        parts = [
            record.get("cve_id") or "",
            record.get("cwe_id") or "",
            record.get("title") or "",
            record.get("description") or "",
            record.get("severity") or "",
            record.get("attack_vector") or "",
            record.get("affected_software") or "",
            record.get("remediation") or "",
            tags_str,
        ]
        return " ".join(p for p in parts if p)

    def _compute_tfidf_vector(self, tokens: List[str]) -> Dict[str, float]:
        """Compute L2-normalized TF-IDF vector from a token list."""
        if not tokens:
            return {}
        tf_counts = collections.Counter(tokens)
        total = float(len(tokens))
        vec: Dict[str, float] = {}
        default_idf = math.log((self._doc_count + 2.0) / 1.0) + 1.0
        for term, count in tf_counts.items():
            tf = (1.0 + math.log(count)) / (1.0 + math.log(total)) if total > 1 else 1.0
            idf = self._idf.get(term, default_idf)
            vec[term] = tf * idf
        return _normalize_vector(vec)

    def _row_to_dict(self, row: sqlite3.Row, include_vector: bool = False) -> dict:
        """Convert a SQLite row into a clean Python dictionary."""
        d = {
            "id": row["id"],
            "cve_id": row["cve_id"] or "",
            "cwe_id": row["cwe_id"] or "",
            "title": row["title"] or "",
            "description": row["description"] or "",
            "severity": (row["severity"] or "medium").lower(),
            "attack_vector": row["attack_vector"] or "",
            "affected_software": row["affected_software"] or "",
            "exploit_code_pattern": row["exploit_code_pattern"] or "",
            "remediation": row["remediation"] or "",
            "detection_signature": row["detection_signature"] or "",
            "source": row["source"] or "knowledge_base",
            "confidence": float(row["confidence"] if row["confidence"] is not None else 0.75),
            "first_seen": row["first_seen"] or "",
            "last_seen": row["last_seen"] or "",
            "times_seen": int(row["times_seen"] if row["times_seen"] is not None else 1),
            "tags": _safe_json_loads(row["tags"], []),
        }
        if include_vector:
            d["tfidf_vector"] = _safe_json_loads(row["tfidf_vector"], {})
        return d

    def _generate_id(self, vuln_data: dict) -> str:
        """Generate a deterministic ID for a vulnerability entry."""
        key = "|".join([
            str(vuln_data.get("cve_id") or "").strip().upper(),
            _normalize_cwe(vuln_data.get("cwe_id")),
            str(vuln_data.get("title") or "").strip().lower(),
            str(vuln_data.get("detection_signature") or "").strip(),
        ])
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
        return f"KB-{digest}"

    def _prepare_record(self, vuln_data: dict) -> dict:
        """Normalize incoming vulnerability dict to match table schema."""
        now = _utc_now_iso()
        tags = vuln_data.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        record = {
            "id": str(vuln_data.get("id") or "").strip() or self._generate_id(vuln_data),
            "cve_id": str(vuln_data.get("cve_id") or "").strip(),
            "cwe_id": _normalize_cwe(vuln_data.get("cwe_id")),
            "title": str(vuln_data.get("title") or "Unnamed Vulnerability").strip(),
            "description": str(vuln_data.get("description") or "").strip(),
            "severity": str(vuln_data.get("severity") or "medium").strip().lower(),
            "attack_vector": str(vuln_data.get("attack_vector") or "code").strip().lower(),
            "affected_software": str(vuln_data.get("affected_software") or "generic").strip(),
            "exploit_code_pattern": str(vuln_data.get("exploit_code_pattern") or "").strip(),
            "remediation": str(vuln_data.get("remediation") or "").strip(),
            "detection_signature": str(vuln_data.get("detection_signature") or "").strip(),
            "source": str(vuln_data.get("source") or "knowledge_base").strip(),
            "confidence": float(vuln_data.get("confidence", 0.80)),
            "first_seen": str(vuln_data.get("first_seen") or now),
            "last_seen": str(vuln_data.get("last_seen") or now),
            "times_seen": int(vuln_data.get("times_seen", 1)),
            "tags": tags,
        }
        return record

    # ------------------------------------------------------------------
    # CRUD & Search
    # ------------------------------------------------------------------
    def add_vulnerability(self, vuln_data: dict) -> str:
        """Insert a vulnerability or deduplicate against existing entries.

        Returns the vulnerability ID.
        """
        record = self._prepare_record(vuln_data)
        now = _utc_now_iso()

        with self._connect() as conn:
            # 1. Exact ID match
            existing = conn.execute(
                "SELECT id, times_seen FROM vulnerabilities WHERE id = ?",
                (record["id"],),
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE vulnerabilities SET last_seen = ?, times_seen = ? WHERE id = ?",
                    (now, int(existing["times_seen"] or 1) + 1, existing["id"]),
                )
                return existing["id"]

            # 2. Exact title + CWE match
            dup_title = conn.execute(
                "SELECT id, times_seen FROM vulnerabilities WHERE LOWER(title) = LOWER(?) AND cwe_id = ?",
                (record["title"], record["cwe_id"]),
            ).fetchone()
            if dup_title:
                conn.execute(
                    "UPDATE vulnerabilities SET last_seen = ?, times_seen = ? WHERE id = ?",
                    (now, int(dup_title["times_seen"] or 1) + 1, dup_title["id"]),
                )
                return dup_title["id"]

        # 3. High semantic similarity match (>= 0.92 with same CWE)
        query_text = self._build_index_text(record)
        similar = self.search_similar(query_text, top_k=3)
        for match in similar:
            if (
                match.get("similarity", 0.0) >= 0.92
                and (not record["cwe_id"] or match.get("cwe_id") == record["cwe_id"])
            ):
                self.update_seen_count(match["id"])
                return match["id"]

        # 4. Insert new record
        tokens = _tokenize(query_text)
        tfidf_vec = self._compute_tfidf_vector(tokens)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO vulnerabilities (
                    id, cve_id, cwe_id, title, description, severity,
                    attack_vector, affected_software, exploit_code_pattern,
                    remediation, detection_signature, source, confidence,
                    first_seen, last_seen, times_seen, tags, tfidf_vector
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["cve_id"],
                    record["cwe_id"],
                    record["title"],
                    record["description"],
                    record["severity"],
                    record["attack_vector"],
                    record["affected_software"],
                    record["exploit_code_pattern"],
                    record["remediation"],
                    record["detection_signature"],
                    record["source"],
                    record["confidence"],
                    record["first_seen"],
                    record["last_seen"],
                    record["times_seen"],
                    json.dumps(record["tags"]),
                    json.dumps(tfidf_vec),
                ),
            )

        self._rebuild_indexes()
        return record["id"]

    def bulk_add(self, vulns: list) -> int:
        """Batch-insert vulnerabilities in a single transaction.

        Returns the number of newly inserted entries.
        """
        if not vulns:
            return 0
        now = _utc_now_iso()
        inserted = 0

        with self._connect() as conn:
            existing_ids = {
                r["id"]
                for r in conn.execute("SELECT id FROM vulnerabilities").fetchall()
            }
            for item in vulns:
                record = self._prepare_record(item)
                if record["id"] in existing_ids:
                    conn.execute(
                        "UPDATE vulnerabilities SET last_seen = ?, times_seen = times_seen + 1 WHERE id = ?",
                        (now, record["id"]),
                    )
                    continue

                tokens = _tokenize(self._build_index_text(record))
                tfidf_vec = self._compute_tfidf_vector(tokens)
                conn.execute(
                    """
                    INSERT INTO vulnerabilities (
                        id, cve_id, cwe_id, title, description, severity,
                        attack_vector, affected_software, exploit_code_pattern,
                        remediation, detection_signature, source, confidence,
                        first_seen, last_seen, times_seen, tags, tfidf_vector
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record["id"],
                        record["cve_id"],
                        record["cwe_id"],
                        record["title"],
                        record["description"],
                        record["severity"],
                        record["attack_vector"],
                        record["affected_software"],
                        record["exploit_code_pattern"],
                        record["remediation"],
                        record["detection_signature"],
                        record["source"],
                        record["confidence"],
                        record["first_seen"],
                        record["last_seen"],
                        record["times_seen"],
                        json.dumps(record["tags"]),
                        json.dumps(tfidf_vec),
                    ),
                )
                existing_ids.add(record["id"])
                inserted += 1

        self._rebuild_indexes()
        return inserted

    def search_similar(self, text: str, top_k: int = 10) -> List[dict]:
        """Search vulnerabilities using TF-IDF cosine similarity."""
        if not text or not text.strip():
            return []
        query_tokens = _tokenize(text)
        if not query_tokens:
            return []
        query_vec = self._compute_tfidf_vector(query_tokens)
        if not query_vec:
            return []

        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM vulnerabilities").fetchall()

        scored: List[Tuple[float, dict]] = []
        for row in rows:
            doc_vec = _safe_json_loads(row["tfidf_vector"], {})
            sim = _cosine_similarity(query_vec, doc_vec)
            if sim > 0.0:
                item = self._row_to_dict(row)
                item["similarity"] = round(sim, 4)
                scored.append((sim, item))

        scored.sort(key=lambda x: x[0], reverse=True)
        return [item for _, item in scored[: max(1, top_k)]]

    def search_by_cwe(self, cwe_id: str) -> List[dict]:
        """Return all vulnerabilities matching a CWE identifier."""
        norm = _normalize_cwe(cwe_id)
        if not norm:
            return []
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM vulnerabilities WHERE UPPER(cwe_id) = ? ORDER BY confidence DESC",
                (norm,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def search_by_severity(self, severity: str) -> List[dict]:
        """Return all vulnerabilities matching a severity level."""
        if not severity:
            return []
        sev = severity.strip().lower()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM vulnerabilities WHERE LOWER(severity) = ? ORDER BY confidence DESC",
                (sev,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_vulnerability(self, vuln_id: str) -> Optional[dict]:
        """Fetch a single vulnerability by ID, or None if not found."""
        if not vuln_id:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM vulnerabilities WHERE id = ?",
                (vuln_id,),
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def update_seen_count(self, vuln_id: str) -> None:
        """Increment times_seen and refresh last_seen for a vulnerability."""
        if not vuln_id:
            return
        now = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                "UPDATE vulnerabilities SET times_seen = COALESCE(times_seen, 0) + 1, last_seen = ? WHERE id = ?",
                (now, vuln_id),
            )

    def get_trending(self, days: int = 30) -> List[dict]:
        """Return vulnerabilities seen within the past `days` days, ranked by frequency."""
        cutoff = (
            datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(days=max(1, days))
        ).isoformat()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM vulnerabilities
                WHERE last_seen >= ?
                ORDER BY times_seen DESC, last_seen DESC
                LIMIT 50
                """,
                (cutoff,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_statistics(self) -> dict:
        """Return summary statistics about the knowledge base."""
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
            sev_rows = conn.execute(
                "SELECT LOWER(severity) AS sev, COUNT(*) AS cnt FROM vulnerabilities GROUP BY LOWER(severity)"
            ).fetchall()
            cwe_rows = conn.execute(
                "SELECT cwe_id, COUNT(*) AS cnt FROM vulnerabilities WHERE cwe_id != '' GROUP BY cwe_id ORDER BY cnt DESC LIMIT 10"
            ).fetchall()
            src_rows = conn.execute(
                "SELECT source, COUNT(*) AS cnt FROM vulnerabilities GROUP BY source"
            ).fetchall()
            seen_sum = conn.execute(
                "SELECT COALESCE(SUM(times_seen), 0) FROM vulnerabilities"
            ).fetchone()[0]

        return {
            "total_vulnerabilities": total,
            "total_observations": int(seen_sum),
            "compiled_signatures": len(self._compiled_signatures),
            "vocabulary_size": len(self._idf),
            "by_severity": {r["sev"]: r["cnt"] for r in sev_rows},
            "top_cwes": {r["cwe_id"]: r["cnt"] for r in cwe_rows},
            "by_source": {r["source"]: r["cnt"] for r in src_rows},
        }

    def get_stats(self) -> dict:
        """Alias for get_statistics()."""
        return self.get_statistics()

    def export_all(self) -> List[dict]:
        """Export every vulnerability record in the knowledge base."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM vulnerabilities ORDER BY severity, title"
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Signature Scanning
    # ------------------------------------------------------------------
    def scan_content(
        self,
        code: str = None,
        url: str = None,
        headers: dict = None,
        dependencies: list = None,
    ) -> List[dict]:
        """Match all compiled regex signatures against code, URL, headers, and dependencies."""
        headers_text = ""
        if headers and isinstance(headers, dict):
            headers_text = "\n".join(f"{k}: {v}" for k, v in headers.items())

        deps_text = ""
        if dependencies and isinstance(dependencies, list):
            dep_lines: List[str] = []
            for dep in dependencies:
                if isinstance(dep, dict):
                    name = dep.get("name") or dep.get("package") or ""
                    ver = dep.get("version") or ""
                    dep_lines.append(f"{name}@{ver}" if ver else str(name))
                else:
                    dep_lines.append(str(dep))
            deps_text = "\n".join(dep_lines)

        targets: List[Tuple[str, str]] = []
        if code:
            targets.append(("code", code))
        if url:
            targets.append(("url", url))
        if headers_text:
            targets.append(("headers", headers_text))
        if deps_text:
            targets.append(("dependencies", deps_text))

        if not targets:
            return []

        findings: List[dict] = []
        seen_ids = set()

        for record, patterns in self._compiled_signatures:
            if record["id"] in seen_ids:
                continue

            vector = record.get("attack_vector", "code")
            matched_evidence: Optional[str] = None

            for target_kind, text in targets:
                if not self._target_matches_vector(target_kind, vector):
                    continue
                for pat in patterns:
                    try:
                        m = pat.search(text)
                    except re.error:
                        continue
                    if m:
                        matched_evidence = f"[{target_kind}] {_extract_snippet(text, m)}"
                        break
                if matched_evidence:
                    break

            if matched_evidence:
                seen_ids.add(record["id"])
                tags = record.get("tags") or []
                category = tags[0] if tags else (record.get("attack_vector") or "vulnerability")
                findings.append({
                    "id": record["id"],
                    "title": record["title"],
                    "severity": record["severity"],
                    "category": category,
                    "cwe_id": record["cwe_id"],
                    "cve_id": record["cve_id"],
                    "description": record["description"],
                    "remediation": record["remediation"],
                    "evidence": matched_evidence,
                    "confidence": record["confidence"],
                    "source": "knowledge_base",
                })

        findings.sort(
            key=lambda f: (_SEVERITY_WEIGHTS.get(f["severity"], 0), f["confidence"]),
            reverse=True,
        )
        return findings

    @staticmethod
    def _target_matches_vector(target_kind: str, attack_vector: str) -> bool:
        """Route signatures to appropriate input surfaces to minimize false positives."""
        av = (attack_vector or "").lower()
        if av in ("headers", "header", "misconfiguration_headers"):
            return target_kind == "headers"
        if av in ("dependencies", "dependency", "supply_chain"):
            return target_kind == "dependencies"
        if av in ("url", "query", "endpoint"):
            return target_kind in ("url", "code")
        if av in ("code", "source_code"):
            return target_kind == "code"
        # General vectors (web, network, config, api, etc.) scan all relevant inputs
        return True

    # ------------------------------------------------------------------
    # Async Orchestrator Wrappers
    # ------------------------------------------------------------------
    async def lookup(
        self,
        code: str = None,
        url: str = None,
        headers: dict = None,
        dependencies: list = None,
    ) -> List[dict]:
        """Async wrapper around scan_content()."""
        return self.scan_content(
            code=code,
            url=url,
            headers=headers,
            dependencies=dependencies,
        )

    async def search(self, query: str, top_k: int = 10) -> dict:
        """Async semantic search returning a structured response dict."""
        results = self.search_similar(query, top_k=top_k)
        return {
            "query": query,
            "total": len(results),
            "results": results,
        }

    async def learn(self, scan_result: dict) -> dict:
        """Ingest confirmed findings from a scan result into the knowledge base."""
        if not isinstance(scan_result, dict):
            return {"learned": 0, "total_kb": self._doc_count}

        raw_findings = scan_result.get("findings")
        if raw_findings is None and "title" in scan_result:
            raw_findings = [scan_result]
        if not isinstance(raw_findings, list):
            return {"learned": 0, "total_kb": self._doc_count}

        learned_ids: List[str] = []
        for finding in raw_findings:
            if not isinstance(finding, dict) or not finding.get("title"):
                continue
            vuln_payload = {
                "cve_id": finding.get("cve_id", ""),
                "cwe_id": finding.get("cwe_id", ""),
                "title": finding.get("title", ""),
                "description": finding.get("description", ""),
                "severity": finding.get("severity", "medium"),
                "attack_vector": finding.get("category") or finding.get("attack_vector") or "web",
                "affected_software": finding.get("affected_software", "generic"),
                "exploit_code_pattern": finding.get("exploit_code_pattern", ""),
                "remediation": finding.get("remediation", ""),
                "detection_signature": finding.get("detection_signature", ""),
                "source": finding.get("source", "scan_feedback"),
                "confidence": float(finding.get("confidence", 0.75)),
                "tags": finding.get("tags") or ([finding["category"]] if finding.get("category") else []),
            }
            vid = self.add_vulnerability(vuln_payload)
            learned_ids.append(vid)

        return {
            "learned": len(learned_ids),
            "ids": learned_ids,
            "total_kb": self._doc_count,
        }

    # ------------------------------------------------------------------
    # Initial Seed Data (110+ real-world vulnerability patterns)
    # ------------------------------------------------------------------
    def _seed_initial_data(self) -> None:
        """Populate the knowledge base with 110+ real-world vulnerability patterns."""
        seed: List[dict] = [
            # === SQL INJECTION (CWE-89) ===
            {
                "id": "KB-SQLI-001",
                "cwe_id": "CWE-89",
                "title": "SQL Injection via String Concatenation",
                "description": "SQL query constructed by concatenating user-controlled input directly into a SQL statement.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "SQL databases (Python/Node/Java/PHP)",
                "detection_signature": r"""(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,120}(?:\+\s*(?:req\.|request\.|params|query|body|user|input|\$_GET|\$_POST)|['"]\s*\+\s*[a-zA-Z_]\w*)""",
                "exploit_code_pattern": r"""['"]\s*(?:OR|AND)\s+['"]?1['"]?\s*=\s*['"]?1""",
                "remediation": "Use parameterized queries / prepared statements instead of string concatenation.",
                "confidence": 0.92,
                "tags": ["sqli", "injection", "database"],
            },
            {
                "id": "KB-SQLI-002",
                "cwe_id": "CWE-89",
                "title": "SQL Injection via JS Template Literal",
                "description": "JavaScript template literal interpolates variables directly into a SQL query string.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Node.js / TypeScript",
                "detection_signature": r"""`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}[^`]*`""",
                "remediation": "Pass bind parameters to the database driver (e.g. pool.query('SELECT * FROM users WHERE id = $1', [id])).",
                "confidence": 0.93,
                "tags": ["sqli", "nodejs", "template-literal"],
            },
            {
                "id": "KB-SQLI-003",
                "cwe_id": "CWE-89",
                "title": "SQL Injection via Python f-string or format()",
                "description": "Python cursor.execute() called with an f-string, %-formatting, or .format() SQL string.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Python DB-API / SQLite / Psycopg2",
                "detection_signature": r"""\.execute\s*\(\s*(?:f['"]|['"][^'"]*(?:%s|\{\})[^'"]*['"]\s*(?:%|\.format\s*\())""",
                "remediation": "Use DB-API parameter placeholders: cursor.execute('SELECT * FROM t WHERE id = %s', (user_id,)).",
                "confidence": 0.94,
                "tags": ["sqli", "python", "f-string"],
            },
            {
                "id": "KB-SQLI-004",
                "cwe_id": "CWE-89",
                "title": "ORM Raw SQL Query Injection",
                "description": "Unsafe raw SQL method (sequelize.query, RawSQL, execute_raw, $queryRawUnsafe) with interpolated input.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Sequelize / Prisma / Django / TypeORM",
                "detection_signature": r"""(?:\.query|\$queryRawUnsafe|\$executeRawUnsafe|\.extra|RawSQL|\.raw)\s*\(\s*(?:f['"]|`[^`]*\$\{|['"][^'"]*['"]\s*\+)""",
                "remediation": "Use ORM query builders or safe parameterized raw query APIs (e.g., Prisma $queryRaw tagged template).",
                "confidence": 0.90,
                "tags": ["sqli", "orm", "raw-sql"],
            },
            {
                "id": "KB-SQLI-005",
                "cwe_id": "CWE-89",
                "title": "UNION-Based SQL Injection Payload in URL",
                "description": "URL or query string contains UNION SELECT SQL injection payload.",
                "severity": "high",
                "attack_vector": "url",
                "affected_software": "Web Applications",
                "detection_signature": r"""(?:%20|\s|\+)UNION(?:%20|\s|\+)+(?:ALL(?:%20|\s|\+)+)?SELECT(?:%20|\s|\+)""",
                "remediation": "Enforce parameterized queries and strict input type validation.",
                "confidence": 0.91,
                "tags": ["sqli", "union", "url"],
            },
            {
                "id": "KB-SQLI-006",
                "cwe_id": "CWE-89",
                "title": "Time-Based Blind SQL Injection Payload",
                "description": "Input contains database sleep/benchmark functions indicative of time-based blind SQLi.",
                "severity": "high",
                "attack_vector": "web",
                "affected_software": "MySQL / PostgreSQL / MSSQL",
                "detection_signature": r"""(?:WAITFOR\s+DELAY|PG_SLEEP\s*\(|SLEEP\s*\(\s*\d+|BENCHMARK\s*\()""",
                "remediation": "Use prepared statements and least-privilege database accounts.",
                "confidence": 0.89,
                "tags": ["sqli", "blind-sqli", "time-based"],
            },
            {
                "id": "KB-SQLI-007",
                "cwe_id": "CWE-89",
                "title": "PHP mysqli_query / mysql_query Injection",
                "description": "PHP database query function directly embeds $_GET, $_POST, or $_REQUEST variables.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "PHP",
                "detection_signature": r"""mysqli?_query\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)""",
                "remediation": "Use PDO or mysqli prepared statements with bind_param().",
                "confidence": 0.95,
                "tags": ["sqli", "php"],
            },
            {
                "id": "KB-SQLI-008",
                "cwe_id": "CWE-89",
                "title": "Go fmt.Sprintf SQL Query Construction",
                "description": "SQL query built via fmt.Sprintf and passed to db.Query or db.Exec.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Go database/sql",
                "detection_signature": r"""fmt\.Sprintf\s*\(\s*['"`]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"`]*%[sv]""",
                "remediation": "Use positional placeholders ($1 or ?) with db.Query(query, args...).",
                "confidence": 0.88,
                "tags": ["sqli", "golang"],
            },

            # === CROSS-SITE SCRIPTING / XSS (CWE-79) ===
            {
                "id": "KB-XSS-001",
                "cwe_id": "CWE-79",
                "title": "DOM XSS via innerHTML / outerHTML",
                "description": "Assigning untrusted data to element.innerHTML or outerHTML allows arbitrary JavaScript execution.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Browser DOM / JavaScript",
                "detection_signature": r"""\.(?:innerHTML|outerHTML)\s*(?:\+)?=\s*(?!['"`]\s*['"`])""",
                "remediation": "Use textContent/innerText for plain text or sanitize HTML with DOMPurify before insertion.",
                "confidence": 0.84,
                "tags": ["xss", "dom-xss", "javascript"],
            },
            {
                "id": "KB-XSS-002",
                "cwe_id": "CWE-79",
                "title": "React dangerouslySetInnerHTML XSS",
                "description": "Using dangerouslySetInnerHTML without strict sanitization exposes React apps to XSS.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "React",
                "detection_signature": r"""dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:""",
                "remediation": "Avoid dangerouslySetInnerHTML or sanitize input with DOMPurify.sanitize().",
                "confidence": 0.86,
                "tags": ["xss", "react", "dom-xss"],
            },
            {
                "id": "KB-XSS-003",
                "cwe_id": "CWE-79",
                "title": "DOM XSS via document.write / document.writeln",
                "description": "document.write() with dynamic content enables DOM-based Cross-Site Scripting.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Browser DOM / JavaScript",
                "detection_signature": r"""document\.write(?:ln)?\s*\(""",
                "remediation": "Replace document.write() with safe DOM creation APIs (createElement + textContent).",
                "confidence": 0.85,
                "tags": ["xss", "dom-xss", "document-write"],
            },
            {
                "id": "KB-XSS-004",
                "cwe_id": "CWE-79",
                "title": "Vue.js v-html Unsanitized Binding",
                "description": "Vue v-html directive renders raw HTML and can execute injected scripts.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Vue.js",
                "detection_signature": r"""\bv-html\s*=\s*['"][^'"]+['"]""",
                "remediation": "Use mustache interpolation {{ }} or sanitize HTML with DOMPurify.",
                "confidence": 0.85,
                "tags": ["xss", "vue"],
            },
            {
                "id": "KB-XSS-005",
                "cwe_id": "CWE-79",
                "title": "Angular bypassSecurityTrustHtml XSS",
                "description": "Calling bypassSecurityTrustHtml/ResourceUrl disables Angular built-in XSS sanitization.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Angular",
                "detection_signature": r"""bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(""",
                "remediation": "Rely on Angular DomSanitizer default sanitization or strictly validate trusted inputs.",
                "confidence": 0.89,
                "tags": ["xss", "angular"],
            },
            {
                "id": "KB-XSS-006",
                "cwe_id": "CWE-79",
                "title": "jQuery .html() / .append() DOM XSS",
                "description": "Passing unescaped user input to jQuery .html(), .append(), or $() executes embedded scripts.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "jQuery",
                "detection_signature": r"""\$\([^)]+\)\.(?:html|append|prepend|after|before)\s*\(\s*(?:req\.|location|window\.|document\.|user|data)""",
                "remediation": "Use .text() instead of .html() or sanitize with DOMPurify.",
                "confidence": 0.86,
                "tags": ["xss", "jquery"],
            },
            {
                "id": "KB-XSS-007",
                "cwe_id": "CWE-79",
                "title": "Reflected Script Tag in URL or Input",
                "description": "Input contains <script> tag or inline event handler typical of reflected/stored XSS.",
                "severity": "high",
                "attack_vector": "web",
                "affected_software": "Web Applications",
                "detection_signature": r"""(?<!innerHTML=')(?<!innerHTML=")(?<!innerHTML=`)(?:<\s*script\b[^>]*>(?!<\\/script>)|<\s*(?:img|svg|body|iframe)\b[^>]*\bon(?:error|load|mouseover|focus)\s*=)""",
                "remediation": "Context-aware output encoding and strict Content-Security-Policy (CSP).",
                "confidence": 0.93,
                "tags": ["xss", "reflected-xss", "stored-xss"],
            },
            {
                "id": "KB-XSS-008",
                "cwe_id": "CWE-79",
                "title": "Unsafe javascript: URI in Anchor or Redirect",
                "description": "Rendering user-controlled URLs in href/src without scheme validation allows javascript: XSS.",
                "severity": "medium",
                "attack_vector": "web",
                "affected_software": "Web Applications / React / HTML",
                "detection_signature": r"""(?:href|src|action)\s*=\s*['"]?\s*javascript:""",
                "remediation": "Validate URL schemes against an allowlist (http:, https:) before rendering.",
                "confidence": 0.91,
                "tags": ["xss", "javascript-uri"],
            },
            {
                "id": "KB-XSS-009",
                "cwe_id": "CWE-79",
                "title": "Reflected XSS via Express res.send(req.query/params)",
                "description": "Express response directly reflects request parameters without HTML escaping.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Express.js",
                "detection_signature": r"""res\.(?:send|write)\s*\([^)]*req\.(?:query|params|body)""",
                "remediation": "Use res.json() for APIs or escape HTML entities before calling res.send().",
                "confidence": 0.85,
                "tags": ["xss", "express", "reflected-xss"],
            },

            # === CSRF (CWE-352) ===
            {
                "id": "KB-CSRF-001",
                "cwe_id": "CWE-352",
                "title": "CSRF Protection Explicitly Disabled",
                "description": "Framework CSRF middleware is disabled (e.g., @csrf_exempt, WTF_CSRF_ENABLED=False, csrf: false).",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Django / Flask / Rails / Express",
                "detection_signature": r"""(?:@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|csrf\s*[:=]\s*false|disableCsrf)""",
                "remediation": "Enable anti-CSRF token validation on all state-changing endpoints.",
                "confidence": 0.90,
                "tags": ["csrf", "access-control"],
            },
            {
                "id": "KB-CSRF-002",
                "cwe_id": "CWE-352",
                "title": "Session Cookie with SameSite=None",
                "description": "Cookie configured with SameSite=None allows cross-origin transmission, increasing CSRF risk.",
                "severity": "medium",
                "attack_vector": "headers",
                "affected_software": "Web Applications",
                "detection_signature": r"""Set-Cookie:[^\r\n]*SameSite\s*=\s*None""",
                "remediation": "Use SameSite=Lax or SameSite=Strict for session cookies and enforce CSRF tokens.",
                "confidence": 0.82,
                "tags": ["csrf", "cookies", "samesite"],
            },
            {
                "id": "KB-CSRF-003",
                "cwe_id": "CWE-352",
                "title": "State-Changing GET Request Handler",
                "description": "Route performs database mutation (delete/update/transfer) on an HTTP GET request.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Web APIs",
                "detection_signature": r"""\.(?:get)\s*\(\s*['"][^'"]*(?:delete|remove|transfer|reset|logout|approve)[^'"]*['"]""",
                "remediation": "Use POST/PUT/DELETE for state-changing operations and require CSRF tokens.",
                "confidence": 0.76,
                "tags": ["csrf", "http-methods"],
            },

            # === SSRF (CWE-918) ===
            {
                "id": "KB-SSRF-001",
                "cwe_id": "CWE-918",
                "title": "SSRF Targeting Cloud Metadata Endpoint",
                "description": "URL or code references AWS/GCP/Azure instance metadata IP 169.254.169.254 or metadata.google.internal.",
                "severity": "critical",
                "attack_vector": "web",
                "affected_software": "AWS / GCP / Azure / Cloud Workloads",
                "detection_signature": r"""(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)""",
                "remediation": "Enforce IMDSv2 (session tokens), block link-local IPs in outbound HTTP clients, and validate URLs.",
                "confidence": 0.96,
                "tags": ["ssrf", "cloud-metadata", "aws"],
            },
            {
                "id": "KB-SSRF-002",
                "cwe_id": "CWE-918",
                "title": "Server-Side Request Forgery via Unvalidated Fetch/Requests",
                "description": "Outbound HTTP client (fetch, axios, requests.get, urllib) called with user-controlled URL.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Node.js / Python",
                "detection_signature": r"""(?:fetch|axios(?:\.get|\.post)?|requests\.(?:get|post|request)|urllib\.request\.urlopen)\s*\(\s*(?:req\.(?:query|body|params)|request\.(?:args|form|json))""",
                "remediation": "Validate target hostnames against an allowlist and resolve DNS to block private/loopback IP ranges.",
                "confidence": 0.90,
                "tags": ["ssrf", "http-client"],
            },
            {
                "id": "KB-SSRF-003",
                "cwe_id": "CWE-918",
                "title": "SSRF Probe to Internal / Loopback IP in URL",
                "description": "URL parameter targets loopback (127.0.0.1, localhost) or RFC1918 private network addresses.",
                "severity": "high",
                "attack_vector": "url",
                "affected_software": "Web Applications",
                "detection_signature": r"""(?:url|target|dest|redirect|uri|proxy|webhook)=https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})""",
                "remediation": "Block private, loopback, and link-local IP ranges after DNS resolution.",
                "confidence": 0.91,
                "tags": ["ssrf", "internal-ip", "url"],
            },
            {
                "id": "KB-SSRF-004",
                "cwe_id": "CWE-918",
                "title": "SSRF Bypass via Automatic Redirect Following",
                "description": "Outbound HTTP request follows redirects without re-validating destination IPs.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Python requests / Node axios / curl",
                "detection_signature": r"""allow_redirects\s*=\s*True|maxRedirects\s*:\s*[1-9]\d*|CURLOPT_FOLLOWLOCATION""",
                "remediation": "Disable automatic redirects for user-supplied URLs or validate every redirect target.",
                "confidence": 0.72,
                "tags": ["ssrf", "redirect"],
            },

            # === RCE / COMMAND INJECTION (CWE-78 / CWE-94) ===
            {
                "id": "KB-RCE-001",
                "cwe_id": "CWE-78",
                "title": "Node.js Command Injection via child_process.exec",
                "description": "child_process.exec/execSync invokes a shell and interpolates dynamic input.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Node.js",
                "detection_signature": r"""(?:child_process\.|require\s*\(\s*['"]child_process['"]\s*\)\.)?exec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[^,)]*\+\s*(?:req\.|user|input|cmd|arg))""",
                "remediation": "Use execFile() or spawn() with shell: false and pass arguments as an array.",
                "confidence": 0.95,
                "tags": ["rce", "command-injection", "nodejs"],
            },
            {
                "id": "KB-RCE-002",
                "cwe_id": "CWE-78",
                "title": "Node.js child_process.spawn with shell: true",
                "description": "Spawning a child process with shell: true re-enables shell metacharacter injection.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Node.js",
                "detection_signature": r"""spawn(?:Sync)?\s*\([^)]*shell\s*:\s*true""",
                "remediation": "Set shell: false (default) and pass command arguments as a discrete array.",
                "confidence": 0.89,
                "tags": ["rce", "command-injection", "nodejs"],
            },
            {
                "id": "KB-RCE-003",
                "cwe_id": "CWE-78",
                "title": "Python OS Command Injection via os.system / os.popen",
                "description": "os.system() or os.popen() executes commands through the system shell.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Python",
                "detection_signature": r"""os\.(?:system|popen)\s*\(""",
                "remediation": "Replace with subprocess.run([...], shell=False) using a list of arguments.",
                "confidence": 0.88,
                "tags": ["rce", "command-injection", "python"],
            },
            {
                "id": "KB-RCE-004",
                "cwe_id": "CWE-78",
                "title": "Python subprocess with shell=True",
                "description": "subprocess.Popen/run/call invoked with shell=True risks shell command injection.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Python",
                "detection_signature": r"""subprocess\.(?:Popen|run|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True""",
                "remediation": "Pass command arguments as a list and set shell=False.",
                "confidence": 0.91,
                "tags": ["rce", "command-injection", "python"],
            },
            {
                "id": "KB-RCE-005",
                "cwe_id": "CWE-94",
                "title": "Arbitrary Code Execution via eval() / exec()",
                "description": "Dynamic code evaluation via eval(), exec(), or new Function() with non-literal input.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "JavaScript / Python / PHP",
                "detection_signature": r"""(?:^|[^\w.])(?:eval|exec)\s*\(\s*(?!['"][^'"]*['"]\s*\))|new\s+Function\s*\(""",
                "remediation": "Remove eval()/exec()/new Function(); use JSON.parse() or ast.literal_eval() for data.",
                "confidence": 0.87,
                "tags": ["rce", "code-injection", "eval"],
            },
            {
                "id": "KB-RCE-006",
                "cwe_id": "CWE-78",
                "title": "PHP Command Execution with User Input",
                "description": "PHP shell_exec, system, passthru, or proc_open called with superglobal input.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "PHP",
                "detection_signature": r"""(?:shell_exec|passthru|system|proc_open)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)""",
                "remediation": "Avoid shell execution or strictly escape arguments with escapeshellarg() and allowlists.",
                "confidence": 0.96,
                "tags": ["rce", "command-injection", "php"],
            },
            {
                "id": "KB-RCE-007",
                "cwe_id": "CWE-78",
                "title": "Shell Metacharacter Command Injection Payload",
                "description": "Input contains shell command chaining operators (; | && ` $()) followed by OS commands.",
                "severity": "high",
                "attack_vector": "web",
                "affected_software": "Web Applications",
                "detection_signature": r"""(?:;|\|\||&&|\$\()\s*(?:cat|id|whoami|uname|wget|curl|nc|bash|sh|powershell|cmd\.exe)\b""",
                "remediation": "Validate input strictly and avoid invoking OS shells.",
                "confidence": 0.90,
                "tags": ["rce", "command-injection", "payload"],
            },

            # === LFI / RFI / PATH TRAVERSAL (CWE-22 / CWE-98) ===
            {
                "id": "KB-LFI-001",
                "cwe_id": "CWE-22",
                "title": "Directory / Path Traversal Sequence",
                "description": "Input contains ../ or ..\\ traversal sequences targeting sensitive files like /etc/passwd or win.ini.",
                "severity": "high",
                "attack_vector": "web",
                "affected_software": "Web Servers / File Handlers",
                "detection_signature": r"""(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f){2,}|/etc/passwd|\\windows\\win\.ini""",
                "remediation": "Canonicalize paths with realpath/path.resolve and verify they remain inside the base directory.",
                "confidence": 0.93,
                "tags": ["path-traversal", "lfi", "file-read"],
            },
            {
                "id": "KB-LFI-002",
                "cwe_id": "CWE-22",
                "title": "Node.js fs Read/Write with Request Input",
                "description": "fs.readFile / fs.createReadStream / res.sendFile receives unvalidated req.params or req.query.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Node.js / Express",
                "detection_signature": r"""(?:fs\.(?:readFile|writeFile|createReadStream|unlink)(?:Sync)?|res\.sendFile)\s*\([^)]*req\.(?:query|params|body)""",
                "remediation": "Resolve paths against a fixed root and verify resolved.startsWith(baseDir + path.sep).",
                "confidence": 0.89,
                "tags": ["path-traversal", "nodejs", "lfi"],
            },
            {
                "id": "KB-LFI-003",
                "cwe_id": "CWE-22",
                "title": "Python File Open with Unsanitized Request Path",
                "description": "Python open() or send_file() uses request arguments without path containment checks.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Python / Flask / Django",
                "detection_signature": r"""(?:open|send_file)\s*\([^)]*request\.(?:args|form|values|GET|POST)""",
                "remediation": "Use werkzeug.utils.secure_filename() or os.path.realpath() prefix verification.",
                "confidence": 0.88,
                "tags": ["path-traversal", "python", "lfi"],
            },
            {
                "id": "KB-LFI-004",
                "cwe_id": "CWE-98",
                "title": "PHP Local / Remote File Inclusion (LFI/RFI)",
                "description": "PHP include/require statement uses unsanitized $_GET/$_POST/$_REQUEST variable.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "PHP",
                "detection_signature": r"""(?:include|require)(?:_once)?\s*\(?[^;]*\$_(?:GET|POST|REQUEST|COOKIE)""",
                "remediation": "Map input keys to an explicit allowlist of local template paths.",
                "confidence": 0.96,
                "tags": ["lfi", "rfi", "php"],
            },
            {
                "id": "KB-LFI-005",
                "cwe_id": "CWE-22",
                "title": "Zip Slip Arbitrary File Overwrite",
                "description": "Archive extraction (extractall / unzip) without validating member paths against directory traversal.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Python zipfile/tarfile / Node unzipper",
                "detection_signature": r"""(?:zipfile\.ZipFile|tarfile\.open)[\s\S]{0,120}\.extractall\s*\(""",
                "remediation": "Validate every archive member's resolved destination path before extracting.",
                "confidence": 0.80,
                "tags": ["path-traversal", "zip-slip", "python"],
            },

            # === XXE (CWE-611) ===
            {
                "id": "KB-XXE-001",
                "cwe_id": "CWE-611",
                "title": "XML External Entity (XXE) Payload",
                "description": "XML document defines an external ENTITY with SYSTEM/PUBLIC URI.",
                "severity": "critical",
                "attack_vector": "web",
                "affected_software": "XML Parsers",
                "detection_signature": r"""<!ENTITY\s+\w+\s+(?:SYSTEM|PUBLIC)\s+['"][^'"]+['"]""",
                "remediation": "Disable DTD processing and external entity resolution in the XML parser.",
                "confidence": 0.96,
                "tags": ["xxe", "xml", "file-read"],
            },
            {
                "id": "KB-XXE-002",
                "cwe_id": "CWE-611",
                "title": "Unsafe Python lxml / xml.etree Parsing",
                "description": "lxml XMLParser with resolve_entities=True or standard xml.etree.ElementTree parsing untrusted XML.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Python lxml / xml.etree",
                "detection_signature": r"""(?:XMLParser\s*\([^)]*resolve_entities\s*=\s*True|xml\.etree\.ElementTree\.fromstring|xml\.dom\.minidom\.parseString)""",
                "remediation": "Use defusedxml or set resolve_entities=False and no_network=True in lxml.",
                "confidence": 0.87,
                "tags": ["xxe", "python", "xml"],
            },
            {
                "id": "KB-XXE-003",
                "cwe_id": "CWE-611",
                "title": "Node.js libxmljs External Entity Expansion",
                "description": "libxmljs.parseXml called with noent: true enables XXE.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Node.js libxmljs",
                "detection_signature": r"""parseXml(?:String)?\s*\([^)]*noent\s*:\s*true""",
                "remediation": "Set noent: false and disallow DTDs when parsing untrusted XML.",
                "confidence": 0.92,
                "tags": ["xxe", "nodejs"],
            },
            {
                "id": "KB-XXE-004",
                "cwe_id": "CWE-611",
                "title": "PHP LIBXML_NOENT Enabled",
                "description": "PHP XML parser called with LIBXML_NOENT flag expands external entities.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "PHP libxml",
                "detection_signature": r"""LIBXML_NOENT""",
                "remediation": "Remove LIBXML_NOENT and call libxml_disable_entity_loader(true).",
                "confidence": 0.90,
                "tags": ["xxe", "php"],
            },

            # === INSECURE DESERIALIZATION (CWE-502) ===
            {
                "id": "KB-DESER-001",
                "cwe_id": "CWE-502",
                "title": "Python Insecure Deserialization via pickle",
                "description": "pickle.loads/load or cPickle can execute arbitrary code on untrusted input.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Python pickle",
                "detection_signature": r"""(?:c?[Pp]ickle|dill|shelve)\.(?:loads?|open)\s*\(""",
                "remediation": "Use JSON or another data-only format instead of pickle for untrusted data.",
                "confidence": 0.93,
                "tags": ["deserialization", "python", "rce"],
            },
            {
                "id": "KB-DESER-002",
                "cwe_id": "CWE-502",
                "title": "Unsafe PyYAML yaml.load() Without SafeLoader",
                "description": "yaml.load() with default/UnsafeLoader allows arbitrary Python object instantiation.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Python PyYAML",
                "detection_signature": r"""yaml\.load\s*\(\s*[^,)]+(?:\s*,\s*Loader\s*=\s*(?:yaml\.)?(?:UnsafeLoader|Loader|FullLoader))?\s*\)""",
                "remediation": "Use yaml.safe_load() or explicitly pass Loader=yaml.SafeLoader.",
                "confidence": 0.90,
                "tags": ["deserialization", "python", "yaml"],
            },
            {
                "id": "KB-DESER-003",
                "cwe_id": "CWE-502",
                "title": "Node.js node-serialize RCE",
                "description": "node-serialize unserialize() executes embedded IIFE functions during deserialization.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Node.js node-serialize",
                "detection_signature": r"""(?:node-serialize|serialize)\.unserialize\s*\(|_$$ND_FUNC$$_""",
                "remediation": "Remove node-serialize and use JSON.parse() with schema validation.",
                "confidence": 0.95,
                "tags": ["deserialization", "nodejs", "rce"],
            },
            {
                "id": "KB-DESER-004",
                "cwe_id": "CWE-502",
                "title": "PHP unserialize() on User Input",
                "description": "Calling PHP unserialize() on untrusted input enables POP chain object injection.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "PHP",
                "detection_signature": r"""unserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)""",
                "remediation": "Use json_decode() or pass ['allowed_classes' => false] to unserialize().",
                "confidence": 0.95,
                "tags": ["deserialization", "php"],
            },
            {
                "id": "KB-DESER-005",
                "cwe_id": "CWE-502",
                "title": "Java ObjectInputStream.readObject() Deserialization",
                "description": "Deserializing untrusted Java streams with ObjectInputStream.readObject() risks RCE.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Java",
                "detection_signature": r"""ObjectInputStream[^;]{0,120}\.readObject\s*\(""",
                "remediation": "Use JSON/Protobuf or apply an ObjectInputFilter allowlist before readObject().",
                "confidence": 0.87,
                "tags": ["deserialization", "java"],
            },

            # === BROKEN AUTHENTICATION & SECRETS (CWE-287 / CWE-347 / CWE-798) ===
            {
                "id": "KB-AUTH-001",
                "cwe_id": "CWE-347",
                "title": "JWT Algorithm 'none' Accepted or Configured",
                "description": "JWT configured or verified with algorithm 'none' bypasses signature verification.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "JWT Libraries",
                "detection_signature": r"""algorithms\s*[:=]\s*\[[^\]]*['"]none['"]|eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.(?:\s|$|['"])""",
                "remediation": "Explicitly restrict accepted JWT algorithms (e.g., ['HS256'] or ['RS256']) and reject 'none'.",
                "confidence": 0.93,
                "tags": ["auth", "jwt", "bypass"],
            },
            {
                "id": "KB-AUTH-002",
                "cwe_id": "CWE-347",
                "title": "JWT Decoded Without Signature Verification",
                "description": "jwt.decode() called with verify=False, verify_signature: False, or jwt.decode instead of jwt.verify.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "PyJWT / jsonwebtoken",
                "detection_signature": r"""jwt\.decode\s*\([^)]*(?:verify\s*=\s*False|verify_signature['"]?\s*:\s*False)""",
                "remediation": "Always verify JWT signatures using jwt.verify() or verify_signature=True.",
                "confidence": 0.95,
                "tags": ["auth", "jwt", "signature-bypass"],
            },
            {
                "id": "KB-AUTH-003",
                "cwe_id": "CWE-798",
                "title": "Weak or Hardcoded JWT Secret",
                "description": "JWT signed with a weak literal secret such as 'secret', 'jwt_secret', or '123456'.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Node.js / Python JWT",
                "detection_signature": r"""jwt\.(?:sign|encode)\s*\([^)]*,\s*['"](?:secret|mysecret|jwt_secret|123456|password|changeme|dev)['"]""",
                "remediation": "Load a high-entropy (>=256-bit) secret from environment/secrets manager.",
                "confidence": 0.94,
                "tags": ["auth", "jwt", "hardcoded-secret"],
            },
            {
                "id": "KB-AUTH-004",
                "cwe_id": "CWE-798",
                "title": "Hardcoded Cloud / API Secret Key",
                "description": "Source code contains hardcoded AWS access keys, Stripe live keys, GitHub tokens, or private keys.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "All Languages",
                "detection_signature": r"""(?:AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{20,}|ghp_[0-9a-zA-Z]{36}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)""",
                "remediation": "Revoke exposed credentials immediately and store secrets in environment variables or a vault.",
                "confidence": 0.98,
                "tags": ["secrets", "hardcoded-credentials", "auth"],
            },
            {
                "id": "KB-AUTH-005",
                "cwe_id": "CWE-798",
                "title": "Hardcoded Password or Database Credential",
                "description": "Password or secret literal assigned directly in source code or connection string.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "All Languages",
                "detection_signature": r"""(?:password|passwd|db_pass|secret_key|api_secret)\s*[:=]\s*['"][^'"]{4,}['"]""",
                "remediation": "Move credentials to environment variables or a secret management service.",
                "confidence": 0.80,
                "tags": ["secrets", "hardcoded-credentials", "auth"],
            },
            {
                "id": "KB-AUTH-006",
                "cwe_id": "CWE-916",
                "title": "Weak Password Hashing (MD5 / SHA1)",
                "description": "Passwords hashed with fast, unsalted MD5 or SHA-1 instead of bcrypt/Argon2/scrypt.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Python / Node.js / PHP",
                "detection_signature": r"""(?:hashlib\.(?:md5|sha1)|crypto\.createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|md5\s*\(\s*\$pass)""",
                "remediation": "Use Argon2id, bcrypt, or scrypt with per-user random salts.",
                "confidence": 0.88,
                "tags": ["auth", "crypto", "password-hashing"],
            },
            {
                "id": "KB-AUTH-007",
                "cwe_id": "CWE-256",
                "title": "Plaintext Password Comparison",
                "description": "Direct string equality comparison between stored password and user-supplied password.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Authentication Handlers",
                "detection_signature": r"""user\.password\s*===?\s*(?:req\.body\.password|password|input_password)""",
                "remediation": "Store salted password hashes and verify with bcrypt.compare() / argon2.verify().",
                "confidence": 0.86,
                "tags": ["auth", "plaintext-password"],
            },

            # === BROKEN ACCESS CONTROL & IDOR (CWE-284 / CWE-639) ===
            {
                "id": "KB-BAC-001",
                "cwe_id": "CWE-639",
                "title": "Insecure Direct Object Reference (IDOR) in DB Lookup",
                "description": "Record fetched or deleted directly by req.params.id without filtering by authenticated user ID.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Express / Mongoose / Sequelize / Prisma",
                "detection_signature": r"""\.(?:findById|findByPk|findByIdAndDelete|findByIdAndUpdate)\s*\(\s*req\.(?:params|query|body)\.\w+""",
                "remediation": "Scope queries to the authenticated principal (e.g., findOne({ _id: id, ownerId: req.user.id })).",
                "confidence": 0.83,
                "tags": ["idor", "access-control", "authorization"],
            },
            {
                "id": "KB-BAC-002",
                "cwe_id": "CWE-284",
                "title": "Supabase Row-Level Security (RLS) Disabled",
                "description": "SQL migration or configuration disables Row-Level Security on a Supabase/PostgreSQL table.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Supabase / PostgreSQL",
                "detection_signature": r"""DISABLE\s+ROW\s+LEVEL\s+SECURITY|USING\s*\(\s*true\s*\)\s*(?:WITH\s+CHECK\s*\(\s*true\s*\))?""",
                "remediation": "Enable RLS (ALTER TABLE ... ENABLE ROW LEVEL SECURITY) and enforce auth.uid() = user_id policies.",
                "confidence": 0.90,
                "tags": ["access-control", "supabase", "rls"],
            },
            {
                "id": "KB-BAC-003",
                "cwe_id": "CWE-284",
                "title": "Firebase Realtime Database / Firestore Open Rules",
                "description": "Firebase security rules allow unauthenticated public read or write access.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Firebase",
                "detection_signature": r"""['"]\.(?:read|write)['"]\s*:\s*true|allow\s+read,\s*write\s*:\s*if\s+true""",
                "remediation": "Restrict Firebase rules to authenticated users (request.auth != null) and check ownership.",
                "confidence": 0.95,
                "tags": ["access-control", "firebase", "misconfiguration"],
            },
            {
                "id": "KB-BAC-004",
                "cwe_id": "CWE-284",
                "title": "Supabase Service Role Key Exposed in Client Code",
                "description": "Supabase service_role key bypasses all RLS policies and must never appear in frontend code.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Supabase / Frontend JS",
                "detection_signature": r"""(?:SUPABASE_SERVICE_ROLE_KEY|service_role)['"]?\s*[:=]\s*['"]eyJ""",
                "remediation": "Use only the anon/publishable key in client code; keep service_role strictly server-side.",
                "confidence": 0.94,
                "tags": ["access-control", "supabase", "secrets"],
            },
            {
                "id": "KB-BAC-005",
                "cwe_id": "CWE-862",
                "title": "Admin / Privileged Route Without Auth Middleware",
                "description": "Admin endpoint defined directly on router without an authentication/role middleware.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Express / Fastify",
                "detection_signature": r"""(?:app|router)\.(?:get|post|put|delete)\s*\(\s*['"]/admin[^'"]*['"]\s*,\s*(?:async\s+)?\(""",
                "remediation": "Attach authentication and RBAC authorization middleware before admin route handlers.",
                "confidence": 0.78,
                "tags": ["access-control", "missing-auth", "admin"],
            },

            # === SECURITY MISCONFIGURATION (CWE-16 / CWE-942 / CWE-209) ===
            {
                "id": "KB-MISC-001",
                "cwe_id": "CWE-942",
                "title": "CORS Wildcard Origin with Credentials",
                "description": "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true or origin reflection.",
                "severity": "high",
                "attack_vector": "headers",
                "affected_software": "Web APIs / CORS",
                "detection_signature": r"""Access-Control-Allow-Origin:\s*\*[\s\S]{0,200}Access-Control-Allow-Credentials:\s*true""",
                "remediation": "Specify an explicit allowlist of trusted origins when credentials are enabled.",
                "confidence": 0.94,
                "tags": ["cors", "misconfiguration", "headers"],
            },
            {
                "id": "KB-MISC-002",
                "cwe_id": "CWE-942",
                "title": "Permissive CORS Origin Reflection in Code",
                "description": "Server reflects req.headers.origin or sets origin: true with credentials: true.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Express / Fastify / Django",
                "detection_signature": r"""cors\s*\(\s*\{[^}]*(?:origin\s*:\s*(?:true|['"]\*['"])|CORS_ALLOW_ALL_ORIGINS\s*=\s*True)""",
                "remediation": "Validate Origin against a strict allowlist of trusted domains.",
                "confidence": 0.87,
                "tags": ["cors", "misconfiguration"],
            },
            {
                "id": "KB-MISC-003",
                "cwe_id": "CWE-215",
                "title": "Debug Mode Enabled in Production Config",
                "description": "Application debug mode (DEBUG = True, app.run(debug=True)) is enabled.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Django / Flask / FastAPI",
                "detection_signature": r"""(?:^|\s)(?:DEBUG\s*=\s*True|app\.run\s*\([^)]*debug\s*=\s*True|NODE_ENV\s*=\s*['"]?development)""",
                "remediation": "Set DEBUG=False and NODE_ENV=production in deployed environments.",
                "confidence": 0.88,
                "tags": ["misconfiguration", "debug-mode"],
            },
            {
                "id": "KB-MISC-004",
                "cwe_id": "CWE-209",
                "title": "Stack Trace / Error Details Leaked in Response",
                "description": "Unhandled exception stack trace or internal file path exposed in HTTP response.",
                "severity": "medium",
                "attack_vector": "web",
                "affected_software": "Web Applications",
                "detection_signature": r"""(?:Traceback \(most recent call last\):|at\s+\w+\s+\([^)]*\.(?:js|ts|py):\d+:\d+\)|Fatal error:.*on line \d+)""",
                "remediation": "Return generic error messages to clients and log detailed stack traces server-side.",
                "confidence": 0.89,
                "tags": ["info-disclosure", "stack-trace", "misconfiguration"],
            },
            {
                "id": "KB-MISC-005",
                "cwe_id": "CWE-538",
                "title": "Exposed .env or .git/config File",
                "description": "URL or response references sensitive .env environment file or .git/config repository metadata.",
                "severity": "critical",
                "attack_vector": "url",
                "affected_software": "Web Servers",
                "detection_signature": r"""(?:/\.env(?:\.local|\.prod)?(?:\b|$)|/\.git/config(?:\b|$)|/\.git/HEAD(?:\b|$))""",
                "remediation": "Deny web server access to dotfiles (.env, .git) and rotate any exposed secrets.",
                "confidence": 0.93,
                "tags": ["info-disclosure", "exposed-file", "misconfiguration"],
            },
            {
                "id": "KB-MISC-006",
                "cwe_id": "CWE-540",
                "title": "Exposed JavaScript Source Map (.js.map)",
                "description": "Production bundle exposes .js.map source map, revealing original source code.",
                "severity": "low",
                "attack_vector": "url",
                "affected_software": "Webpack / Vite / Frontend",
                "detection_signature": r"""\.js\.map(?:\?|$|\s)|//# sourceMappingURL=[^\s]+\.map""",
                "remediation": "Disable public source maps in production builds or restrict access to internal networks.",
                "confidence": 0.85,
                "tags": ["info-disclosure", "source-map"],
            },
            {
                "id": "KB-MISC-007",
                "cwe_id": "CWE-200",
                "title": "Verbose Server / X-Powered-By Header Disclosure",
                "description": "HTTP response header reveals exact framework/server version (X-Powered-By / Server).",
                "severity": "low",
                "attack_vector": "headers",
                "affected_software": "Express / PHP / Apache / Nginx",
                "detection_signature": r"""X-Powered-By:\s*(?:Express|PHP/[\d.]+|ASP\.NET)""",
                "remediation": "Disable X-Powered-By (e.g. app.disable('x-powered-by')) and strip server version banners.",
                "confidence": 0.84,
                "tags": ["headers", "info-disclosure"],
            },
            {
                "id": "KB-MISC-008",
                "cwe_id": "CWE-319",
                "title": "Missing Strict-Transport-Security (HSTS) Header",
                "description": "HTTPS response lacks Strict-Transport-Security header, permitting SSL-stripping attacks.",
                "severity": "medium",
                "attack_vector": "headers",
                "affected_software": "Web Servers",
                "detection_signature": r"""\A(?![\s\S]*Strict-Transport-Security:)[\s\S]*HTTP/""",
                "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                "confidence": 0.70,
                "tags": ["headers", "hsts", "tls"],
            },

            # === INSECURE CRYPTOGRAPHY (CWE-327 / CWE-338 / CWE-295) ===
            {
                "id": "KB-CRYPTO-001",
                "cwe_id": "CWE-338",
                "title": "Insecure Randomness via Math.random() for Tokens",
                "description": "Math.random() is not cryptographically secure and must not be used for tokens, keys, or OTPs.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "JavaScript / Node.js",
                "detection_signature": r"""(?:token|secret|password|otp|reset|nonce|csrf|session_?id|api_?key)[^;\n]{0,80}Math\.random\s*\(\s*\)|Math\.random\s*\(\s*\)[^;\n]{0,80}(?:token|secret|password|otp|reset|nonce|csrf|session_?id|api_?key)""",
                "remediation": "Use crypto.randomBytes() / crypto.randomUUID() in Node.js or window.crypto.getRandomValues() in browsers.",
                "confidence": 0.78,
                "tags": ["crypto", "weak-prng", "javascript"],
            },
            {
                "id": "KB-CRYPTO-002",
                "cwe_id": "CWE-327",
                "title": "AES Encryption in Insecure ECB Mode",
                "description": "ECB mode does not use an IV and leaks plaintext patterns across identical blocks.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "OpenSSL / PyCryptodome / Node crypto",
                "detection_signature": r"""(?:AES\.MODE_ECB|aes-(?:128|192|256)-ecb|AES/ECB/)""",
                "remediation": "Use authenticated encryption such as AES-GCM or ChaCha20-Poly1305.",
                "confidence": 0.95,
                "tags": ["crypto", "ecb-mode"],
            },
            {
                "id": "KB-CRYPTO-003",
                "cwe_id": "CWE-329",
                "title": "Hardcoded / Static Initialization Vector (IV)",
                "description": "Using a constant or all-zero IV breaks semantic security of CBC/CTR/GCM modes.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Cryptographic Implementations",
                "detection_signature": r"""(?:iv\s*=\s*b?['"](?:\\x00|0){8,}['"]|iv\s*=\s*Buffer\.alloc\s*\(\s*16\s*\))""",
                "remediation": "Generate a fresh random IV/nonce per encryption operation using a CSPRNG.",
                "confidence": 0.90,
                "tags": ["crypto", "static-iv"],
            },
            {
                "id": "KB-CRYPTO-004",
                "cwe_id": "CWE-295",
                "title": "TLS Certificate Verification Disabled",
                "description": "Disabling TLS verification (verify=False, rejectUnauthorized: false) enables MITM attacks.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Python requests / Node.js TLS",
                "detection_signature": r"""(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0)""",
                "remediation": "Keep TLS certificate verification enabled and configure custom CA bundles if needed.",
                "confidence": 0.94,
                "tags": ["crypto", "tls", "mitm"],
            },
            {
                "id": "KB-CRYPTO-005",
                "cwe_id": "CWE-326",
                "title": "Weak TLS Protocol Version (SSLv3 / TLSv1.0 / TLSv1.1)",
                "description": "Legacy SSL/TLS protocol versions are vulnerable to POODLE, BEAST, and downgrade attacks.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "TLS Servers / Clients",
                "detection_signature": r"""(?:PROTOCOL_SSLv3|PROTOCOL_TLSv1(?:_1)?|TLSv1\.0|SSLv3)""",
                "remediation": "Enforce TLS 1.2 or TLS 1.3 minimum.",
                "confidence": 0.90,
                "tags": ["crypto", "tls", "weak-protocol"],
            },
            {
                "id": "KB-CRYPTO-006",
                "cwe_id": "CWE-338",
                "title": "Python random Module Used for Security Tokens",
                "description": "Python's random module is predictable; use secrets for tokens, passwords, or keys.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Python",
                "detection_signature": r"""random\.(?:choice|randint|randrange)\s*\([^)]*(?:token|secret|key|otp|pin|password)""",
                "remediation": "Replace random with secrets.token_urlsafe() or secrets.choice().",
                "confidence": 0.84,
                "tags": ["crypto", "python", "weak-prng"],
            },

            # === OPEN REDIRECT (CWE-601) ===
            {
                "id": "KB-REDIR-001",
                "cwe_id": "CWE-601",
                "title": "Server-Side Open Redirect via Request Parameter",
                "description": "res.redirect() or redirect() uses unvalidated user-supplied next/url/redirect parameter.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Express / Flask / Django",
                "detection_signature": r"""(?:res\.redirect|redirect)\s*\(\s*(?:req\.(?:query|params|body)|request\.(?:args|GET))""",
                "remediation": "Allow only relative paths starting with '/' (not '//') or validate against an origin allowlist.",
                "confidence": 0.87,
                "tags": ["open-redirect", "phishing"],
            },
            {
                "id": "KB-REDIR-002",
                "cwe_id": "CWE-601",
                "title": "Client-Side Open Redirect via window.location",
                "description": "Assigning URLSearchParams or location.hash directly to window.location enables open redirect / XSS.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Browser JavaScript",
                "detection_signature": r"""window\.location(?:\.href)?\s*=\s*(?:params\.get|new\s+URLSearchParams|location\.hash)""",
                "remediation": "Validate target URLs with new URL() and enforce same-origin or allowlisted domains.",
                "confidence": 0.85,
                "tags": ["open-redirect", "dom", "javascript"],
            },

            # === PROTOTYPE POLLUTION (CWE-1321) ===
            {
                "id": "KB-PROTO-001",
                "cwe_id": "CWE-1321",
                "title": "Prototype Pollution Payload (__proto__ / constructor.prototype)",
                "description": "Input contains __proto__ or constructor.prototype keys attempting to pollute Object.prototype.",
                "severity": "high",
                "attack_vector": "web",
                "affected_software": "JavaScript / Node.js",
                "detection_signature": r"""(?:\[\s*['"]__proto__['"]\s*\]\s*=|\.__proto__\s*=|['"]__proto__['"]\s*:|constructor\s*\[\s*['"]prototype['"]\s*\]\s*=|constructor\.prototype\s*\[[^\]]+\]\s*=)""",
                "remediation": "Reject keys '__proto__', 'constructor', 'prototype' in recursive merges or use Object.create(null).",
                "confidence": 0.92,
                "tags": ["prototype-pollution", "nodejs"],
            },
            {
                "id": "KB-PROTO-002",
                "cwe_id": "CWE-1321",
                "title": "Unsafe Deep Merge / lodash.merge with Request Body",
                "description": "Passing untrusted req.body into recursive merge/extend functions can cause prototype pollution.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Node.js / Lodash",
                "detection_signature": r"""(?:_\.merge|lodash\.merge|deepmerge|extend)\s*\([^)]*req\.(?:body|query)""",
                "remediation": "Upgrade lodash >= 4.17.21, validate JSON schemas, and strip __proto__/constructor keys.",
                "confidence": 0.85,
                "tags": ["prototype-pollution", "lodash", "nodejs"],
            },

            # === NOSQL INJECTION (CWE-943) ===
            {
                "id": "KB-NOSQL-001",
                "cwe_id": "CWE-943",
                "title": "MongoDB $where JavaScript Execution Injection",
                "description": "MongoDB $where operator evaluates JavaScript on the server and is vulnerable to injection.",
                "severity": "critical",
                "attack_vector": "web",
                "affected_software": "MongoDB / Mongoose",
                "detection_signature": r"""['"]?\$where['"]?\s*:""",
                "remediation": "Avoid $where completely; use standard MongoDB query operators with typed inputs.",
                "confidence": 0.93,
                "tags": ["nosql-injection", "mongodb"],
            },
            {
                "id": "KB-NOSQL-002",
                "cwe_id": "CWE-943",
                "title": "NoSQL Operator Injection ($ne / $gt / $regex)",
                "description": "Request payload or query contains MongoDB operator injection such as {\"$ne\": null}.",
                "severity": "high",
                "attack_vector": "web",
                "affected_software": "MongoDB / Express",
                "detection_signature": r"""\{\s*['"]\$(?:ne|gt|gte|lt|lte|in|nin|regex)['"]\s*:""",
                "remediation": "Cast expected scalar fields (String(req.body.username)) or sanitize $-prefixed keys.",
                "confidence": 0.90,
                "tags": ["nosql-injection", "mongodb"],
            },
            {
                "id": "KB-NOSQL-003",
                "cwe_id": "CWE-943",
                "title": "Unvalidated req.body Passed to Mongoose find/findOne",
                "description": "Passing raw req.body or req.query directly into .find() / .findOne() enables NoSQL injection.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Mongoose / MongoDB",
                "detection_signature": r"""\.(?:find|findOne|deleteOne|updateOne)\s*\(\s*req\.(?:body|query)\s*\)""",
                "remediation": "Explicitly pick and type-check allowed query fields before passing to Mongoose.",
                "confidence": 0.89,
                "tags": ["nosql-injection", "mongoose"],
            },

            # === GRAPHQL (CWE-200 / CWE-400) ===
            {
                "id": "KB-GQL-001",
                "cwe_id": "CWE-200",
                "title": "GraphQL Introspection Query Enabled",
                "description": "GraphQL __schema / __type introspection exposes the full API schema to attackers.",
                "severity": "low",
                "attack_vector": "web",
                "affected_software": "Apollo / GraphQL",
                "detection_signature": r"""(?:__schema\s*\{|__type\s*\(|introspection\s*:\s*true)""",
                "remediation": "Disable GraphQL introspection in production (introspection: false).",
                "confidence": 0.86,
                "tags": ["graphql", "info-disclosure"],
            },
            {
                "id": "KB-GQL-002",
                "cwe_id": "CWE-400",
                "title": "GraphQL Batching / Alias DoS Without Depth Limit",
                "description": "GraphQL server allows unbounded query batching or deeply nested queries.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Apollo Server / GraphQL",
                "detection_signature": r"""allowBatchedHttpRequests\s*:\s*true""",
                "remediation": "Enforce query depth limiting, complexity analysis, and disable or cap query batching.",
                "confidence": 0.84,
                "tags": ["graphql", "dos"],
            },

            # === WEBSOCKET CSWSH (CWE-346 / CWE-319) ===
            {
                "id": "KB-WS-001",
                "cwe_id": "CWE-346",
                "title": "Unencrypted WebSocket (ws://) Connection",
                "description": "Using ws:// instead of wss:// exposes WebSocket traffic to interception and tampering.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "WebSocket Clients / Servers",
                "detection_signature": r"""new\s+WebSocket\s*\(\s*['"]ws://(?!localhost|127\.0\.0\.1)""",
                "remediation": "Use wss:// (WebSocket over TLS) for all non-local connections.",
                "confidence": 0.88,
                "tags": ["websocket", "tls"],
            },
            {
                "id": "KB-WS-002",
                "cwe_id": "CWE-346",
                "title": "Cross-Site WebSocket Hijacking (Missing Origin Check)",
                "description": "WebSocketServer configured with verifyClient returning true or no Origin header validation.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Node.js ws / Socket.IO",
                "detection_signature": r"""verifyClient\s*:\s*(?:\([^)]*\)\s*=>\s*true|function[^{]*\{\s*return\s+true)""",
                "remediation": "Validate the Origin header against an explicit allowlist and require anti-CSRF tokens.",
                "confidence": 0.87,
                "tags": ["websocket", "cswsh", "csrf"],
            },

            # === RACE CONDITIONS / TOCTOU (CWE-362 / CWE-367) ===
            {
                "id": "KB-RACE-001",
                "cwe_id": "CWE-367",
                "title": "Time-of-Check to Time-of-Use (TOCTOU) File Race",
                "description": "Checking file existence with existsSync/os.path.exists before opening allows symlink/race attacks.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Python / Node.js",
                "detection_signature": r"""(?:os\.path\.exists|fs\.existsSync)\s*\([^)]+\)[\s\S]{0,100}(?:open|fs\.(?:readFile|writeFile|unlink))""",
                "remediation": "Open the file directly with exclusive/atomic flags (e.g., os.O_CREAT | os.O_EXCL) and handle errors.",
                "confidence": 0.76,
                "tags": ["race-condition", "toctou"],
            },
            {
                "id": "KB-RACE-002",
                "cwe_id": "CWE-362",
                "title": "Potential Double-Spend / Non-Atomic Balance Update",
                "description": "Reading balance/quota and updating in separate queries without a transaction or row lock.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Database Applications",
                "detection_signature": r"""balance\s*(?:>=|>)\s*amount[\s\S]{0,120}(?:balance\s*-=\s*amount|UPDATE\s+\w+\s+SET\s+balance)""",
                "remediation": "Use atomic conditional SQL updates (UPDATE ... SET balance = balance - ? WHERE balance >= ?) or SELECT FOR UPDATE.",
                "confidence": 0.78,
                "tags": ["race-condition", "business-logic"],
            },

            # === MASS ASSIGNMENT (CWE-915) ===
            {
                "id": "KB-MASS-001",
                "cwe_id": "CWE-915",
                "title": "Mass Assignment via Model.create(req.body)",
                "description": "Passing entire req.body directly to ORM create/update allows attackers to overwrite privileged fields (e.g., isAdmin, role).",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Sequelize / Mongoose / Prisma / TypeORM",
                "detection_signature": r"""\.(?:create|update|findByIdAndUpdate|insertMany)\s*\(\s*req\.body\s*\)""",
                "remediation": "Destructure only explicitly allowed fields from req.body before persistence.",
                "confidence": 0.89,
                "tags": ["mass-assignment", "orm"],
            },
            {
                "id": "KB-MASS-002",
                "cwe_id": "CWE-915",
                "title": "Django / Rails Mass Assignment (fields = '__all__' / permit!)",
                "description": "Exposing all model fields in serializer/form or calling params.permit! enables mass assignment.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Django REST Framework / Ruby on Rails",
                "detection_signature": r"""(?:fields\s*=\s*['"]__all__['"]|params\.permit!)""",
                "remediation": "Explicitly list allowed fields in Meta.fields or params.permit(:field1, :field2).",
                "confidence": 0.86,
                "tags": ["mass-assignment", "django", "rails"],
            },

            # === SERVER-SIDE TEMPLATE INJECTION / SSTI (CWE-1336) ===
            {
                "id": "KB-SSTI-001",
                "cwe_id": "CWE-1336",
                "title": "Jinja2 / Flask Server-Side Template Injection",
                "description": "render_template_string() or Template() called with concatenated/formatted user input.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "Python Flask / Jinja2",
                "detection_signature": r"""(?:render_template_string|jinja2\.Template)\s*\(\s*(?:f['"]|[^)]*(?:\+|%|\.format|request\.))""",
                "remediation": "Use render_template() with static template files and pass user data as context variables.",
                "confidence": 0.94,
                "tags": ["ssti", "jinja2", "rce"],
            },
            {
                "id": "KB-SSTI-002",
                "cwe_id": "CWE-1336",
                "title": "Node.js Template Engine SSTI (EJS / Pug / Handlebars)",
                "description": "Compiling/rendering a template string built from user input in EJS, Pug, or Handlebars.",
                "severity": "critical",
                "attack_vector": "code",
                "affected_software": "EJS / Pug / Handlebars",
                "detection_signature": r"""(?:ejs\.render|pug\.render|Handlebars\.compile)\s*\(\s*(?:req\.|user|input|template)""",
                "remediation": "Use precompiled static templates and pass untrusted data as template variables only.",
                "confidence": 0.90,
                "tags": ["ssti", "nodejs", "rce"],
            },
            {
                "id": "KB-SSTI-003",
                "cwe_id": "CWE-1336",
                "title": "SSTI Arithmetic Evaluation Probe ({{7*7}} / ${7*7})",
                "description": "Input contains classic Server-Side Template Injection probe expressions.",
                "severity": "high",
                "attack_vector": "web",
                "affected_software": "Template Engines",
                "detection_signature": r"""(?:\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\}|<%=?\s*7\s*\*\s*7\s*%>)""",
                "remediation": "Never pass user-supplied strings as template source.",
                "confidence": 0.92,
                "tags": ["ssti", "probe"],
            },
            {
                "id": "KB-SSTI-004",
                "cwe_id": "CWE-79",
                "title": "Handlebars Unescaped Triple-Stache {{{...}}}",
                "description": "Triple-stache {{{variable}}} disables HTML escaping in Handlebars/Mustache.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Handlebars / Mustache",
                "detection_signature": r"""\{\{\{[^}]+\}\}\}""",
                "remediation": "Use double-stache {{variable}} for automatic HTML escaping.",
                "confidence": 0.80,
                "tags": ["xss", "handlebars", "templates"],
            },

            # === HTTP REQUEST SMUGGLING & HEADER INJECTION (CWE-444 / CWE-113) ===
            {
                "id": "KB-SMUG-001",
                "cwe_id": "CWE-444",
                "title": "HTTP Request Smuggling (CL.TE / TE.CL Conflict)",
                "description": "HTTP message contains both Content-Length and Transfer-Encoding headers.",
                "severity": "high",
                "attack_vector": "headers",
                "affected_software": "Reverse Proxies / HTTP/1.1 Servers",
                "detection_signature": r"""Content-Length:[^\r\n]+[\s\S]{0,200}Transfer-Encoding:\s*chunked|Transfer-Encoding:\s*chunked[\s\S]{0,200}Content-Length:""",
                "remediation": "Normalize HTTP/1.1 parsing, reject ambiguous CL+TE requests, and prefer HTTP/2 end-to-end.",
                "confidence": 0.91,
                "tags": ["http-smuggling", "headers"],
            },
            {
                "id": "KB-SMUG-002",
                "cwe_id": "CWE-113",
                "title": "HTTP Header / CRLF Injection",
                "description": "Setting HTTP response headers with unvalidated user input containing CR/LF characters.",
                "severity": "high",
                "attack_vector": "web",
                "affected_software": "Web Applications",
                "detection_signature": r"""(?:%0d%0a|%0a%0d|\r\n)\s*(?:Set-Cookie|Location|X-|Content-Type):""",
                "remediation": "Strip CR and LF characters from all values written into HTTP headers.",
                "confidence": 0.92,
                "tags": ["crlf-injection", "headers"],
            },

            # === CACHE POISONING (CWE-349) ===
            {
                "id": "KB-CACHE-001",
                "cwe_id": "CWE-349",
                "title": "Web Cache Poisoning via Unkeyed X-Forwarded-Host",
                "description": "Application trusts X-Forwarded-Host or X-Original-URL without proxy validation, enabling cache poisoning.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Web Applications / CDNs",
                "detection_signature": r"""req\.headers\[['"](?:x-forwarded-host|x-original-url|x-rewrite-url)['"]\]""",
                "remediation": "Ignore unkeyed forwarding headers unless behind a trusted reverse proxy that strips/overwrites them.",
                "confidence": 0.81,
                "tags": ["cache-poisoning", "headers"],
            },
            {
                "id": "KB-CACHE-002",
                "cwe_id": "CWE-524",
                "title": "Sensitive Response Cached Publicly",
                "description": "Cache-Control: public combined with Set-Cookie or Authorization risks cross-user cache leak.",
                "severity": "medium",
                "attack_vector": "headers",
                "affected_software": "CDNs / Web Servers",
                "detection_signature": r"""Cache-Control:[^\r\n]*public[\s\S]{0,200}Set-Cookie:""",
                "remediation": "Use 'Cache-Control: no-store, private' on authenticated or cookie-setting responses.",
                "confidence": 0.85,
                "tags": ["cache-poisoning", "headers"],
            },

            # === SUBDOMAIN TAKEOVER & CLICKJACKING (CWE-350 / CWE-1021) ===
            {
                "id": "KB-SUB-001",
                "cwe_id": "CWE-350",
                "title": "Potential Subdomain Takeover Fingerprint",
                "description": "Response body matches unclaimed cloud hosting error page (GitHub Pages, Heroku, S3, Azure).",
                "severity": "high",
                "attack_vector": "web",
                "affected_software": "DNS / Cloud Hosting",
                "detection_signature": r"""(?:There isn't a GitHub Pages site here|NoSuchBucket|No such app|herokucdn\.com/error-pages|404 Web Site not found)""",
                "remediation": "Remove dangling DNS CNAME/A records pointing to deprovisioned cloud resources.",
                "confidence": 0.91,
                "tags": ["subdomain-takeover", "dns"],
            },
            {
                "id": "KB-CLICK-001",
                "cwe_id": "CWE-1021",
                "title": "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                "description": "HTTP response lacks X-Frame-Options and CSP frame-ancestors directive.",
                "severity": "medium",
                "attack_vector": "headers",
                "affected_software": "Web Applications",
                "detection_signature": r"""\A(?![\s\S]*(?:X-Frame-Options:|frame-ancestors))[\s\S]*Content-Type:\s*text/html""",
                "remediation": "Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and 'Content-Security-Policy: frame-ancestors \"none\"'.",
                "confidence": 0.78,
                "tags": ["clickjacking", "headers"],
            },

            # === UNVALIDATED FILE UPLOAD (CWE-434) ===
            {
                "id": "KB-UPLOAD-001",
                "cwe_id": "CWE-434",
                "title": "Unrestricted File Upload Preserving Original Filename",
                "description": "File upload handler saves files using originalname/filename without extension allowlisting.",
                "severity": "high",
                "attack_vector": "code",
                "affected_software": "Multer / Flask / PHP",
                "detection_signature": r"""(?:file\.originalname|filename\s*:\s*\([^)]*\)\s*=>\s*cb\s*\(\s*null\s*,\s*file\.originalname|move_uploaded_file\s*\([^)]*\$_FILES)""",
                "remediation": "Generate random UUID filenames, validate magic bytes & MIME allowlist, and store outside webroot.",
                "confidence": 0.88,
                "tags": ["file-upload", "rce"],
            },

            # === REDOS (CWE-1333) ===
            {
                "id": "KB-REDOS-001",
                "cwe_id": "CWE-1333",
                "title": "Regular Expression Denial of Service (ReDoS) Nested Quantifier",
                "description": "Regex contains nested quantifiers like (a+)+ or (.*)* that cause catastrophic backtracking.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "JavaScript / Python / Java",
                "detection_signature": r"""\((?:[^()]*[+*][^()]*)\)[+*]""",
                "remediation": "Rewrite regex to eliminate nested quantifiers or use linear-time regex engines (re2).",
                "confidence": 0.82,
                "tags": ["redos", "dos", "regex"],
            },
            {
                "id": "KB-REDOS-002",
                "cwe_id": "CWE-1333",
                "title": "User-Controlled Pattern Passed to RegExp / re.compile",
                "description": "Constructing a regular expression directly from request input enables ReDoS.",
                "severity": "medium",
                "attack_vector": "code",
                "affected_software": "Node.js / Python",
                "detection_signature": r"""(?:new\s+RegExp|re\.compile)\s*\(\s*(?:req\.(?:query|params|body)|request\.(?:args|form))""",
                "remediation": "Escape regex metacharacters or avoid compiling user input as regex.",
                "confidence": 0.89,
                "tags": ["redos", "dos"],
            },

            # === SUPPLY CHAIN / DEPENDENCY VULNERABILITIES (CWE-1104 / CWE-829) ===
            {
                "id": "KB-SUP-001",
                "cve_id": "CVE-2021-44228",
                "cwe_id": "CWE-502",
                "title": "Apache Log4j2 Remote Code Execution (Log4Shell)",
                "description": "log4j-core versions 2.0-beta9 through 2.14.1 allow JNDI LDAP RCE via logged strings.",
                "severity": "critical",
                "attack_vector": "dependencies",
                "affected_software": "org.apache.logging.log4j:log4j-core",
                "detection_signature": r"""log4j-core[@:\s]+2\.(?:[0-9]|1[0-4])(?:\.\d+)?\b|\$\{jndi:(?:ldap|rmi|dns)://""",
                "remediation": "Upgrade log4j-core to 2.17.1 or later.",
                "confidence": 0.98,
                "tags": ["supply-chain", "log4shell", "rce"],
            },
            {
                "id": "KB-SUP-002",
                "cve_id": "CVE-2021-23337",
                "cwe_id": "CWE-78",
                "title": "Lodash Command Injection / Prototype Pollution (< 4.17.21)",
                "description": "Lodash versions prior to 4.17.21 are vulnerable to template command injection and prototype pollution.",
                "severity": "high",
                "attack_vector": "dependencies",
                "affected_software": "lodash",
                "detection_signature": r"""lodash[@:\s]+(?:[0-3]\.|4\.(?:[0-9]|1[0-6])\.|4\.17\.(?:[0-9]|1\d|20)\b)""",
                "remediation": "Upgrade lodash to >= 4.17.21.",
                "confidence": 0.92,
                "tags": ["supply-chain", "npm", "lodash"],
            },
            {
                "id": "KB-SUP-003",
                "cve_id": "CVE-2020-14343",
                "cwe_id": "CWE-502",
                "title": "PyYAML Arbitrary Code Execution (< 5.4)",
                "description": "PyYAML versions before 5.4 allow arbitrary code execution via FullLoader.",
                "severity": "critical",
                "attack_vector": "dependencies",
                "affected_software": "pyyaml",
                "detection_signature": r"""pyyaml[@:=\s]+(?:[0-4]\.|5\.[0-3](?:\.\d+)?\b)""",
                "remediation": "Upgrade PyYAML to >= 5.4 and use yaml.safe_load().",
                "confidence": 0.93,
                "tags": ["supply-chain", "pypi", "deserialization"],
            },
            {
                "id": "KB-SUP-004",
                "cve_id": "CVE-2023-45857",
                "cwe_id": "CWE-200",
                "title": "Axios XSRF-TOKEN Header Leakage (< 1.6.0)",
                "description": "Axios < 1.6.0 leaks confidential XSRF-TOKEN headers to third-party hosts.",
                "severity": "medium",
                "attack_vector": "dependencies",
                "affected_software": "axios",
                "detection_signature": r"""axios[@:\s]+(?:0\.|1\.[0-5]\.)""",
                "remediation": "Upgrade axios to >= 1.6.0.",
                "confidence": 0.90,
                "tags": ["supply-chain", "npm", "axios"],
            },
            {
                "id": "KB-SUP-005",
                "cve_id": "CVE-2024-29041",
                "cwe_id": "CWE-601",
                "title": "Express.js Open Redirect (< 4.19.2)",
                "description": "Express versions before 4.19.2 are vulnerable to open redirect via malformed URLs in res.location/redirect.",
                "severity": "medium",
                "attack_vector": "dependencies",
                "affected_software": "express",
                "detection_signature": r"""express[@:\s]+(?:[0-3]\.|4\.(?:[0-9]|1[0-8])\.|4\.19\.[01]\b)""",
                "remediation": "Upgrade express to >= 4.19.2.",
                "confidence": 0.90,
                "tags": ["supply-chain", "npm", "express"],
            },
            {
                "id": "KB-SUP-006",
                "cwe_id": "CWE-494",
                "title": "Unpinned Dependency Version (* or latest)",
                "description": "Using '*' or 'latest' for dependency versions risks silent supply-chain compromise.",
                "severity": "medium",
                "attack_vector": "dependencies",
                "affected_software": "npm / pip",
                "detection_signature": r"""[@:\s]+(?:\*|latest)\b""",
                "remediation": "Pin exact dependency versions and commit lockfiles (package-lock.json / poetry.lock).",
                "confidence": 0.85,
                "tags": ["supply-chain", "dependency-confusion"],
            },
            {
                "id": "KB-SUP-007",
                "cwe_id": "CWE-829",
                "title": "Malicious / Compromised Package (event-stream / node-ipc)",
                "description": "Dependency list references historically compromised npm packages (event-stream@3.3.6, flatmap-stream, node-ipc).",
                "severity": "critical",
                "attack_vector": "dependencies",
                "affected_software": "npm",
                "detection_signature": r"""(?:event-stream@3\.3\.6|flatmap-stream|node-ipc@10\.1\.[12])""",
                "remediation": "Remove compromised package versions immediately and audit lockfiles.",
                "confidence": 0.99,
                "tags": ["supply-chain", "malware", "npm"],
            },
            {
                "id": "KB-SUP-008",
                "cve_id": "CVE-2023-32681",
                "cwe_id": "CWE-200",
                "title": "Python requests Proxy-Authorization Leak (< 2.31.0)",
                "description": "Python requests < 2.31.0 leaks Proxy-Authorization headers to destination servers on HTTP redirects.",
                "severity": "medium",
                "attack_vector": "dependencies",
                "affected_software": "requests",
                "detection_signature": r"""requests[@:=\s]+(?:1\.|2\.(?:[0-9]|1\d|2\d|30)\.)""",
                "remediation": "Upgrade requests to >= 2.31.0.",
                "confidence": 0.90,
                "tags": ["supply-chain", "pypi", "requests"],
            },
        ]

        # Add 50+ additional real-world patterns across web, cloud, API, mobile, and code security
        # to ensure 110+ comprehensive signatures.
        extra_seed: List[dict] = [
            {
                "id": "KB-INJ-009", "cwe_id": "CWE-90", "title": "LDAP Injection via Unescaped Filter",
                "description": "User input concatenated directly into an LDAP search filter.",
                "severity": "high", "attack_vector": "code", "affected_software": "LDAP Clients",
                "detection_signature": r"""ldap\.(?:search|bind)\w*\s*\([^)]*(?:\+|f['"]|\$\{)""",
                "remediation": "Escape special LDAP characters (*, (, ), \\, NUL) before constructing filters.",
                "confidence": 0.87, "tags": ["ldap-injection", "injection"],
            },
            {
                "id": "KB-INJ-010", "cwe_id": "CWE-643", "title": "XPath Injection via String Concatenation",
                "description": "XPath query built by concatenating user input enables authentication bypass or data extraction.",
                "severity": "high", "attack_vector": "code", "affected_software": "XML / XPath",
                "detection_signature": r"""(?:xpath|selectNodes|evaluate)\s*\([^)]*(?:\+|f['"]|\$\{)""",
                "remediation": "Use parameterized XPath variables or precompiled XPath expressions.",
                "confidence": 0.85, "tags": ["xpath-injection", "injection"],
            },
            {
                "id": "KB-INJ-011", "cwe_id": "CWE-74", "title": "CSV / Formula Injection Prefix",
                "description": "Exported CSV cell begins with =, +, -, or @ which Excel/Calc executes as a formula.",
                "severity": "medium", "attack_vector": "code", "affected_software": "CSV Exporters",
                "detection_signature": r"""(?:csv\.writer|stringify)\b[\s\S]{0,80}(?:writerow|writeRecords)""",
                "remediation": "Prefix cell values starting with =, +, -, @, \\t, \\r with a single quote (').",
                "confidence": 0.70, "tags": ["csv-injection", "export"],
            },
            {
                "id": "KB-INJ-012", "cwe_id": "CWE-94", "title": "Python __import__ with Dynamic Input",
                "description": "Calling __import__() or importlib.import_module() with user-controlled module name.",
                "severity": "high", "attack_vector": "code", "affected_software": "Python",
                "detection_signature": r"""(?:__import__|importlib\.import_module)\s*\(\s*(?:request\.|user|input|arg)""",
                "remediation": "Restrict dynamic imports to an explicit allowlist of module names.",
                "confidence": 0.88, "tags": ["rce", "python", "dynamic-import"],
            },
            {
                "id": "KB-INJ-013", "cwe_id": "CWE-94", "title": "Node.js Dynamic require() with User Input",
                "description": "Passing request parameters into require() allows arbitrary module loading.",
                "severity": "high", "attack_vector": "code", "affected_software": "Node.js",
                "detection_signature": r"""require\s*\(\s*(?:req\.(?:query|params|body)|`[^`]*\$\{)""",
                "remediation": "Use a static map/switch of allowed modules instead of dynamic require().",
                "confidence": 0.90, "tags": ["rce", "nodejs", "dynamic-import"],
            },
            {
                "id": "KB-XSS-010", "cwe_id": "CWE-79", "title": "PostMessage Handler Missing Origin Validation",
                "description": "window.addEventListener('message', ...) processes event.data without checking event.origin.",
                "severity": "high", "attack_vector": "code", "affected_software": "Browser JavaScript",
                "detection_signature": r"""addEventListener\s*\(\s*['"]message['"]\s*,(?![\s\S]{0,160}\.origin)""",
                "remediation": "Always verify event.origin against a strict allowlist before using event.data.",
                "confidence": 0.82, "tags": ["xss", "postmessage", "dom"],
            },
            {
                "id": "KB-XSS-011", "cwe_id": "CWE-79", "title": "postMessage Target Origin Wildcard (*)",
                "description": "Calling postMessage(data, '*') broadcasts potentially sensitive data to any embedding origin.",
                "severity": "medium", "attack_vector": "code", "affected_software": "Browser JavaScript",
                "detection_signature": r"""\.postMessage\s*\([^,]+,\s*['"]\*['"]\s*\)""",
                "remediation": "Specify the exact targetOrigin URL instead of '*'.",
                "confidence": 0.84, "tags": ["postmessage", "info-disclosure"],
            },
            {
                "id": "KB-XSS-012", "cwe_id": "CWE-79", "title": "DOM XSS via setTimeout / setInterval String Argument",
                "description": "Passing a string instead of a function to setTimeout/setInterval acts like eval().",
                "severity": "medium", "attack_vector": "code", "affected_software": "JavaScript",
                "detection_signature": r"""(?:setTimeout|setInterval)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)""",
                "remediation": "Pass a function reference to setTimeout/setInterval rather than a string.",
                "confidence": 0.86, "tags": ["xss", "eval", "javascript"],
            },
            {
                "id": "KB-XSS-013", "cwe_id": "CWE-79", "title": "Django mark_safe / |safe Filter on Untrusted Data",
                "description": "Using mark_safe() or |safe disables Django auto-escaping and can introduce XSS.",
                "severity": "high", "attack_vector": "code", "affected_software": "Django",
                "detection_signature": r"""(?:mark_safe\s*\(|format_html\s*\([^)]*\+|safe\s*\}\})""",
                "remediation": "Use format_html() with positional arguments or bleach/nh3 sanitization.",
                "confidence": 0.82, "tags": ["xss", "django"],
            },
            {
                "id": "KB-AUTH-008", "cwe_id": "CWE-384", "title": "Session Cookie Missing HttpOnly Flag",
                "description": "Session cookie configured with httpOnly: false allows JavaScript access via document.cookie.",
                "severity": "medium", "attack_vector": "code", "affected_software": "Express-session / Cookies",
                "detection_signature": r"""httpOnly\s*:\s*false""",
                "remediation": "Set httpOnly: true on all session and authentication cookies.",
                "confidence": 0.89, "tags": ["auth", "cookies", "xss"],
            },
            {
                "id": "KB-AUTH-009", "cwe_id": "CWE-614", "title": "Session Cookie Missing Secure Flag",
                "description": "Cookie configured with secure: false can be transmitted over unencrypted HTTP.",
                "severity": "medium", "attack_vector": "code", "affected_software": "Express-session / Cookies",
                "detection_signature": r"""cookie\s*:\s*\{[^}]*secure\s*:\s*false""",
                "remediation": "Set secure: true for production cookies served over HTTPS.",
                "confidence": 0.85, "tags": ["auth", "cookies", "tls"],
            },
            {
                "id": "KB-AUTH-010", "cwe_id": "CWE-287", "title": "Hardcoded Session Secret in Express / Flask",
                "description": "Framework session secret key is hardcoded to a static string literal.",
                "severity": "high", "attack_vector": "code", "affected_software": "Express / Flask / Django",
                "detection_signature": r"""(?:app\.secret_key|SECRET_KEY|session\s*\(\s*\{[^}]*secret)\s*[:=]\s*['"][^'"]{1,32}['"]""",
                "remediation": "Load session secrets from a secure environment variable.",
                "confidence": 0.85, "tags": ["auth", "secrets", "session"],
            },
            {
                "id": "KB-AUTH-011", "cwe_id": "CWE-798", "title": "Hardcoded Stripe / SendGrid / Twilio / Slack Token",
                "description": "Third-party API key (SendGrid SG., Slack xoxb-, Twilio SK) hardcoded in source.",
                "severity": "critical", "attack_vector": "code", "affected_software": "All Languages",
                "detection_signature": r"""(?:SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|xox[baprs]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_-]{35})""",
                "remediation": "Rotate the leaked API key immediately and inject via environment variables.",
                "confidence": 0.97, "tags": ["secrets", "api-key"],
            },
            {
                "id": "KB-AUTH-012", "cwe_id": "CWE-798", "title": "Database Connection String with Embedded Password",
                "description": "MongoDB, PostgreSQL, or MySQL URI embeds username and password in plaintext.",
                "severity": "high", "attack_vector": "code", "affected_software": "Databases",
                "detection_signature": r"""(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis)://[^:\s'"]+:[^@\s'"]+@[^\s'"]+""",
                "remediation": "Store connection strings in environment variables / secret managers, never in source code.",
                "confidence": 0.91, "tags": ["secrets", "database", "credentials"],
            },
            {
                "id": "KB-AUTH-013", "cwe_id": "CWE-208", "title": "Non-Constant-Time Secret / Token Comparison",
                "description": "Comparing HMAC signatures or API tokens with == or === leaks timing side-channels.",
                "severity": "low", "attack_vector": "code", "affected_software": "Python / Node.js",
                "detection_signature": r"""(?:signature|hmac|api_key|webhook_secret)\s*===?\s*(?:req\.|header|expected)""",
                "remediation": "Use crypto.timingSafeEqual() (Node) or hmac.compare_digest() (Python).",
                "confidence": 0.78, "tags": ["crypto", "timing-attack", "auth"],
            },
            {
                "id": "KB-MISC-009", "cwe_id": "CWE-16", "title": "Missing Content-Security-Policy (CSP) Header",
                "description": "HTML response does not include a Content-Security-Policy header.",
                "severity": "medium", "attack_vector": "headers",
                "affected_software": "Web Applications",
                "detection_signature": r"""\A(?![\s\S]*Content-Security-Policy:)[\s\S]*Content-Type:\s*text/html""",
                "remediation": "Define a strict Content-Security-Policy header restricting script-src and object-src.",
                "confidence": 0.76, "tags": ["headers", "csp", "xss"],
            },
            {
                "id": "KB-MISC-010", "cwe_id": "CWE-16", "title": "Permissive CSP with unsafe-inline or unsafe-eval",
                "description": "Content-Security-Policy allows 'unsafe-inline' or 'unsafe-eval' in script-src/default-src, weakening XSS protection.",
                "severity": "medium", "attack_vector": "headers",
                "affected_software": "Web Applications",
                "detection_signature": r"""Content-Security-Policy:(?:[^\r\n]*;\s*)?(?:script-src|default-src)\b[^;\r\n]*'(?:unsafe-inline|unsafe-eval)'""",
                "remediation": "Replace 'unsafe-inline'/'unsafe-eval' with cryptographic nonces or hashes.",
                "confidence": 0.87, "tags": ["headers", "csp", "xss"],
            },
            {
                "id": "KB-MISC-011", "cwe_id": "CWE-16", "title": "Missing X-Content-Type-Options: nosniff",
                "description": "Response lacks X-Content-Type-Options: nosniff, allowing MIME-type sniffing.",
                "severity": "low", "attack_vector": "headers",
                "affected_software": "Web Servers",
                "detection_signature": r"""\A(?![\s\S]*X-Content-Type-Options:\s*nosniff)[\s\S]*Content-Type:""",
                "remediation": "Add 'X-Content-Type-Options: nosniff' to all HTTP responses.",
                "confidence": 0.72, "tags": ["headers", "mime-sniffing"],
            },
            {
                "id": "KB-MISC-012", "cwe_id": "CWE-200", "title": "Spring Boot Actuator / Swagger Exposed",
                "description": "URL targets sensitive management/debug endpoints (/actuator/env, /heapdump, /phpinfo.php).",
                "severity": "high", "attack_vector": "url",
                "affected_software": "Spring Boot / PHP",
                "detection_signature": r"""(?:/actuator/(?:env|heapdump|mappings|beans)|/phpinfo\.php|/server-status)""",
                "remediation": "Disable sensitive actuator/diagnostic endpoints in production or restrict by auth/IP.",
                "confidence": 0.90, "tags": ["info-disclosure", "misconfiguration", "url"],
            },
            {
                "id": "KB-MISC-013", "cwe_id": "CWE-250", "title": "Docker Container Running as Root",
                "description": "Dockerfile explicitly sets USER root or lacks a non-root USER instruction.",
                "severity": "medium", "attack_vector": "code",
                "affected_software": "Docker / Containers",
                "detection_signature": r"""(?:^|\n)\s*USER\s+root\b""",
                "remediation": "Create and switch to an unprivileged user (e.g., USER appuser) in Dockerfile.",
                "confidence": 0.86, "tags": ["container", "docker", "privilege"],
            },
            {
                "id": "KB-MISC-014", "cwe_id": "CWE-250", "title": "Kubernetes Privileged Container",
                "description": "Pod securityContext sets privileged: true, granting host-level capabilities.",
                "severity": "critical", "attack_vector": "code", "affected_software": "Kubernetes",
                "detection_signature": r"""privileged\s*:\s*true""",
                "remediation": "Set privileged: false and drop unnecessary Linux capabilities.",
                "confidence": 0.92, "tags": ["kubernetes", "container", "privilege-escalation"],
            },
            {
                "id": "KB-MISC-015", "cwe_id": "CWE-732", "title": "Overly Permissive File Permissions (chmod 777)",
                "description": "Setting world-writable permissions (0777 / 777) allows any local user to modify files.",
                "severity": "medium", "attack_vector": "code", "affected_software": "Unix / Python / Node.js",
                "detection_signature": r"""(?:chmod\s+(?:-R\s+)?777|os\.chmod\s*\([^,]+,\s*0o?777|fs\.chmod(?:Sync)?\s*\([^,]+,\s*0o?777)""",
                "remediation": "Apply least-privilege permissions (e.g., 0o600 for secrets, 0o755 for directories).",
                "confidence": 0.91, "tags": ["permissions", "misconfiguration"],
            },
            {
                "id": "KB-API-001", "cwe_id": "CWE-770", "title": "Missing Rate Limiting on Authentication Endpoint",
                "description": "Login/OTP/password-reset route lacks rate limiting, enabling brute-force attacks.",
                "severity": "medium", "attack_vector": "code", "affected_software": "Web APIs",
                "detection_signature": r"""(?:app|router)\.post\s*\(\s*['"]/(?:login|signin|auth|forgot-password|verify-otp)['"]\s*,\s*(?:async\s+)?\(req""",
                "remediation": "Apply rate-limiting middleware (e.g., express-rate-limit) and account lockout.",
                "confidence": 0.74, "tags": ["api", "brute-force", "rate-limit"],
            },
            {
                "id": "KB-API-002", "cwe_id": "CWE-345", "title": "Webhook Signature Verification Missing or Bypassed",
                "description": "Webhook handler processes event payload without verifying HMAC signature header.",
                "severity": "high", "attack_vector": "code", "affected_software": "Stripe / GitHub / Webhook APIs",
                "detection_signature": r"""(?:app|router)\.post\s*\(\s*['"]/webhook[^'"]*['"][\s\S]{0,180}JSON\.parse\s*\(\s*req\.body""",
                "remediation": "Verify cryptographic webhook signatures (e.g., stripe.webhooks.constructEvent) using raw body.",
                "confidence": 0.75, "tags": ["api", "webhook", "signature"],
            },
            {
                "id": "KB-API-003", "cwe_id": "CWE-20", "title": "Unbounded Pagination / Limit Parameter DoS",
                "description": "Database query limit/take taken directly from req.query without a maximum cap.",
                "severity": "medium", "attack_vector": "code", "affected_software": "REST / GraphQL APIs",
                "detection_signature": r"""\.(?:limit|take)\s*\(\s*(?:Number|parseInt)?\s*\(?\s*req\.query\.\w+""",
                "remediation": "Clamp pagination limit to a safe maximum (e.g., Math.min(limit, 100)).",
                "confidence": 0.80, "tags": ["api", "dos", "pagination"],
            },
            {
                "id": "KB-API-004", "cwe_id": "CWE-200", "title": "Sensitive User Fields Returned in API Response",
                "description": "API returns full user object including passwordHash/salt/secret without projection.",
                "severity": "high", "attack_vector": "web", "affected_software": "Web APIs",
                "detection_signature": r"""['"](?:password_hash|passwordHash|hashed_password|twoFactorSecret|privateKey)['"]\s*:""",
                "remediation": "Explicitly select/serialize only safe public fields in API responses.",
                "confidence": 0.83, "tags": ["api", "info-disclosure", "excessive-data"],
            },
            {
                "id": "KB-DESER-006", "cwe_id": "CWE-502", "title": "Python marshal.loads Untrusted Deserialization",
                "description": "marshal.loads() is not secure against maliciously constructed data and can crash or exploit Python.",
                "severity": "high", "attack_vector": "code", "affected_software": "Python",
                "detection_signature": r"""marshal\.loads?\s*\(""",
                "remediation": "Use JSON for untrusted data serialization.",
                "confidence": 0.86, "tags": ["deserialization", "python"],
            },
            {
                "id": "KB-DESER-007", "cwe_id": "CWE-502", "title": "Python jsonpickle.decode RCE",
                "description": "jsonpickle.decode() can instantiate arbitrary Python classes and execute code.",
                "severity": "critical", "attack_vector": "code", "affected_software": "Python jsonpickle",
                "detection_signature": r"""jsonpickle\.decode\s*\(""",
                "remediation": "Use standard json.loads() instead of jsonpickle for untrusted payloads.",
                "confidence": 0.94, "tags": ["deserialization", "python", "rce"],
            },
            {
                "id": "KB-CRYPTO-007", "cwe_id": "CWE-327", "title": "Weak DES / 3DES / RC4 Cipher Usage",
                "description": "Legacy ciphers (DES, 3DES, RC4, Blowfish) have small block/key sizes and known cryptanalytic breaks.",
                "severity": "high", "attack_vector": "code", "affected_software": "OpenSSL / Node / Python",
                "detection_signature": r"""(?:DES\.new|ARC4\.new|createCipheriv\s*\(\s*['"](?:des|des-ede3|rc4))""",
                "remediation": "Migrate to AES-256-GCM or ChaCha20-Poly1305.",
                "confidence": 0.92, "tags": ["crypto", "weak-cipher"],
            },
            {
                "id": "KB-CRYPTO-008", "cwe_id": "CWE-327",
                "title": "Deprecated Node.js crypto.createCipher (No IV)",
                "description": "crypto.createCipher derives keys via weak MD5 without salt or explicit IV.",
                "severity": "high", "attack_vector": "code", "affected_software": "Node.js",
                "detection_signature": r"""crypto\.createCipher\s*\(""",
                "remediation": "Use crypto.createCipheriv() with a random IV and strong KDF (scrypt/PBKDF2).",
                "confidence": 0.91, "tags": ["crypto", "nodejs"],
            },
            {
                "id": "KB-CRYPTO-009", "cwe_id": "CWE-326", "title": "Weak RSA Key Size (< 2048 bits)",
                "description": "Generating RSA keys smaller than 2048 bits (e.g., 512 or 1024) is vulnerable to factorization.",
                "severity": "high", "attack_vector": "code", "affected_software": "OpenSSL / Cryptography / Node",
                "detection_signature": r"""(?:key_size|modulusLength|bits)\s*[:=]\s*(?:512|768|1024)\b""",
                "remediation": "Use at least 2048-bit (preferably 3072/4096-bit) RSA keys or ECDSA P-256/Ed25519.",
                "confidence": 0.90, "tags": ["crypto", "rsa"],
            },
            {
                "id": "KB-CLOUD-001", "cwe_id": "CWE-732", "title": "AWS S3 Bucket Public Read/Write ACL",
                "description": "S3 bucket configured with public-read or public-read-write ACL exposes data publicly.",
                "severity": "high", "attack_vector": "code", "affected_software": "AWS S3 / Terraform",
                "detection_signature": r"""acl\s*[:=]\s*['"]public-read(?:-write)?['"]""",
                "remediation": "Set ACL to 'private' and enable S3 Block Public Access.",
                "confidence": 0.91, "tags": ["cloud", "aws", "s3"],
            },
            {
                "id": "KB-CLOUD-002", "cwe_id": "CWE-284", "title": "Overly Permissive IAM Policy (*:* Wildcard)",
                "description": "IAM policy grants Action: '*' on Resource: '*', violating least privilege.",
                "severity": "high", "attack_vector": "code", "affected_software": "AWS IAM / Terraform",
                "detection_signature": r"""['"]Action['"]\s*:\s*['"]\*['"][\s\S]{0,80}['"]Resource['"]\s*:\s*['"]\*['"]""",
                "remediation": "Scope IAM actions and resource ARNs to the minimum required.",
                "confidence": 0.92, "tags": ["cloud", "aws", "iam"],
            },
            {
                "id": "KB-CLOUD-003", "cwe_id": "CWE-284", "title": "Security Group Open to 0.0.0.0/0 on Sensitive Port",
                "description": "Firewall/security group exposes SSH (22), RDP (3389), or DB ports to 0.0.0.0/0.",
                "severity": "high", "attack_vector": "code", "affected_software": "Terraform / AWS / GCP",
                "detection_signature": r"""(?:from_port|port)\s*=\s*(?:22|3389|5432|3306|27017)[\s\S]{0,120}0\.0\.0\.0/0""",
                "remediation": "Restrict ingress CIDR blocks to VPN/bastion IPs.",
                "confidence": 0.89, "tags": ["cloud", "network", "firewall"],
            },
            {
                "id": "KB-SQLI-009", "cwe_id": "CWE-89", "title": "SQL ORDER BY / Column Name Injection",
                "description": "Dynamic ORDER BY or table/column name interpolated from user input.",
                "severity": "high", "attack_vector": "code", "affected_software": "SQL Databases",
                "detection_signature": r"""ORDER\s+BY\s+(?:\$\{[^}]+\}|['"]\s*\+\s*(?:req\.|sort|order|col))""",
                "remediation": "Map sort/column parameters through a strict allowlist dictionary.",
                "confidence": 0.89, "tags": ["sqli", "order-by"],
            },
            {
                "id": "KB-SQLI-010", "cwe_id": "CWE-89", "title": "SQLite3 / PostgreSQL Error-Based SQLi Probe",
                "description": "Response contains raw SQL syntax error revealing database engine and query structure.",
                "severity": "medium", "attack_vector": "web", "affected_software": "SQL Databases",
                "detection_signature": r"""(?:You have an error in your SQL syntax|SQLSTATE\[\w+\]|sqlite3\.OperationalError|PG::SyntaxError|unterminated quoted string at or near)""",
                "remediation": "Use parameterized queries and suppress raw database error messages in responses.",
                "confidence": 0.92, "tags": ["sqli", "info-disclosure"],
            },
            {
                "id": "KB-SUP-009", "cve_id": "CVE-2022-22965", "cwe_id": "CWE-94", "title": "Spring4Shell RCE (Spring Framework < 5.3.18)",
                "description": "Spring Framework data binding on JDK 9+ allows ClassLoader manipulation RCE.",
                "severity": "critical", "attack_vector": "dependencies", "affected_software": "spring-webmvc",
                "detection_signature": r"""spring-(?:webmvc|beans)[@:\s]+(?:4\.|5\.[0-2]\.|5\.3\.(?:[0-9]|1[0-7])\b)""",
                "remediation": "Upgrade Spring Framework to >= 5.3.18 or 5.2.20.",
                "confidence": 0.94, "tags": ["supply-chain", "java", "rce"],
            },
            {
                "id": "KB-SUP-010", "cve_id": "CVE-2023-26136", "cwe_id": "CWE-1321", "title": "tough-cookie Prototype Pollution (< 4.1.3)",
                "description": "tough-cookie < 4.1.3 is vulnerable to Prototype Pollution via CookieJar.",
                "severity": "high", "attack_vector": "dependencies", "affected_software": "tough-cookie",
                "detection_signature": r"""tough-cookie[@:\s]+(?:[0-3]\.|4\.0\.|4\.1\.[0-2]\b)""",
                "remediation": "Upgrade tough-cookie to >= 4.1.3.",
                "confidence": 0.90, "tags": ["supply-chain", "npm", "prototype-pollution"],
            },
            {
                "id": "KB-SUP-011", "cve_id": "CVE-2021-32803", "cwe_id": "CWE-22", "title": "node-tar Arbitrary File Creation (< 6.1.9)",
                "description": "node-tar < 6.1.9 allows arbitrary file overwrite via symlink/hardlink traversal.",
                "severity": "high", "attack_vector": "dependencies", "affected_software": "tar",
                "detection_signature": r"""(?:^|\s)tar[@:\s]+(?:[0-5]\.|6\.0\.|6\.1\.[0-8]\b)""",
                "remediation": "Upgrade tar to >= 6.1.9.",
                "confidence": 0.89, "tags": ["supply-chain", "npm", "path-traversal"],
            },
            {
                "id": "KB-SUP-012", "cve_id": "CVE-2023-36665", "cwe_id": "CWE-1321", "title": "protobufjs Prototype Pollution (< 7.2.4)",
                "description": "protobufjs < 7.2.4 allows prototype pollution via crafted .proto files or inputs.",
                "severity": "high", "attack_vector": "dependencies", "affected_software": "protobufjs",
                "detection_signature": r"""protobufjs[@:\s]+(?:[0-6]\.|7\.[01]\.|7\.2\.[0-3]\b)""",
                "remediation": "Upgrade protobufjs to >= 7.2.4.",
                "confidence": 0.90, "tags": ["supply-chain", "npm", "prototype-pollution"],
            },
            {
                "id": "KB-SUP-013", "cwe_id": "CWE-319", "title": "Insecure HTTP Package Registry URL",
                "description": "Package manager configured to fetch dependencies over unencrypted http:// registry.",
                "severity": "high", "attack_vector": "code", "affected_software": "npm / pip / Maven",
                "detection_signature": r"""(?:registry\s*=|--index-url\s+|extra-index-url\s+)http://""",
                "remediation": "Use https:// for all package registries and verify package integrity hashes.",
                "confidence": 0.91, "tags": ["supply-chain", "tls"],
            },
            {
                "id": "KB-RCE-008", "cwe_id": "CWE-94", "title": "Node.js vm.runInNewContext / vm2 Sandbox Escape",
                "description": "Node.js built-in vm module is not a security sandbox; untrusted code can escape to host.",
                "severity": "critical", "attack_vector": "code", "affected_software": "Node.js vm / vm2",
                "detection_signature": r"""vm\.(?:runInNewContext|runInThisContext|runInContext|Script)\s*\(""",
                "remediation": "Do not run untrusted code in Node's vm module; use isolated-vm or OS-level containers.",
                "confidence": 0.86, "tags": ["rce", "sandbox-escape", "nodejs"],
            },
            {
                "id": "KB-RCE-009", "cwe_id": "CWE-94", "title": "PHP preg_replace /e Code Execution",
                "description": "preg_replace with /e modifier evaluates replacement string as PHP code.",
                "severity": "critical", "attack_vector": "code", "affected_software": "PHP",
                "detection_signature": r"""preg_replace\s*\(\s*['"][^'"]*/[imsxADSUXJu]*e[imsxADSUXJu]*['"]""",
                "remediation": "Use preg_replace_callback() instead of the deprecated /e modifier.",
                "confidence": 0.94, "tags": ["rce", "php"],
            },
            {
                "id": "KB-RCE-010", "cwe_id": "CWE-94", "title": "Python assert Used for Security / Auth Check",
                "description": "Python assert statements are stripped when running with -O optimization flag.",
                "severity": "medium", "attack_vector": "code", "affected_software": "Python",
                "detection_signature": r"""assert\s+(?:user\.|is_admin|authenticated|authorized|permission)""",
                "remediation": "Use explicit if/raise PermissionError checks instead of assert.",
                "confidence": 0.85, "tags": ["access-control", "python"],
            },
            {
                "id": "KB-WEB-001", "cwe_id": "CWE-798", "title": "Client-Side Secret in Vite/Next/CRA Public Env Var",
                "description": "Secret/private key placed in NEXT_PUBLIC_, VITE_, or REACT_APP_ env var is bundled into client JS.",
                "severity": "high", "attack_vector": "code", "affected_software": "Next.js / Vite / Create React App",
                "detection_signature": r"""(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|API_KEY|PASSWORD)""",
                "remediation": "Remove public prefixes from secret env vars and access them only in server-side code.",
                "confidence": 0.90, "tags": ["secrets", "frontend", "nextjs"],
            },
            {
                "id": "KB-WEB-002", "cwe_id": "CWE-200", "title": "Next.js getServerSideProps Returning Secrets",
                "description": "Server-side props serialize sensitive env vars or tokens directly into __NEXT_DATA__.",
                "severity": "high", "attack_vector": "code", "affected_software": "Next.js",
                "detection_signature": r"""getServerSideProps[\s\S]{0,200}process\.env\.(?:SECRET|PRIVATE|DATABASE_URL|JWT_SECRET)""",
                "remediation": "Never pass server-only environment variables in props returned from getServerSideProps.",
                "confidence": 0.86, "tags": ["secrets", "nextjs", "info-disclosure"],
            },
            {
                "id": "KB-WEB-003", "cwe_id": "CWE-352", "title": "HTML Form Missing Anti-CSRF Hidden Token",
                "description": "POST HTML form lacks a hidden CSRF token input field.",
                "severity": "medium", "attack_vector": "code", "affected_software": "HTML / Web Templates",
                "detection_signature": r"""<form\b[^>]*method\s*=\s*['"]post['"][^>]*>(?![\s\S]{0,300}csrf)""",
                "remediation": "Include a server-verified CSRF token field in every state-changing HTML form.",
                "confidence": 0.72, "tags": ["csrf", "html"],
            },
            {
                "id": "KB-WEB-004", "cwe_id": "CWE-1021", "title": "Cross-Origin Window Opener Tabnabbing (target=_blank)",
                "description": "Anchor with target='_blank' missing rel='noopener noreferrer' allows window.opener manipulation.",
                "severity": "low", "attack_vector": "code", "affected_software": "HTML / React",
                "detection_signature": r"""target\s*=\s*['"]_blank['"](?![^>]*noopener)""",
                "remediation": "Add rel='noopener noreferrer' to external target='_blank' links.",
                "confidence": 0.80, "tags": ["tabnabbing", "html"],
            },
            {
                "id": "KB-WEB-005", "cwe_id": "CWE-601", "title": "Server-Side Redirect to Unsanitized Host Header",
                "description": "Constructing redirect URLs from req.headers.host enables host header poisoning.",
                "severity": "medium", "attack_vector": "code", "affected_software": "Web Frameworks",
                "detection_signature": r"""redirect\s*\([^)]*req\.headers\.host""",
                "remediation": "Use a configured canonical base URL from environment config rather than Host header.",
                "confidence": 0.84, "tags": ["host-header-injection", "open-redirect"],
            },
            {
                "id": "KB-WEB-006", "cwe_id": "CWE-400", "title": "Express body-parser Without Payload Size Limit",
                "description": "Configuring express.json() with huge or unbounded limit risks memory exhaustion DoS.",
                "severity": "low", "attack_vector": "code", "affected_software": "Express.js",
                "detection_signature": r"""express\.json\s*\(\s*\{\s*limit\s*:\s*['"](?:[5-9]\d{2}mb|\d+gb)['"]""",
                "remediation": "Enforce tight request body size limits (e.g., '1mb' or '100kb').",
                "confidence": 0.82, "tags": ["dos", "express"],
            },
            {
                "id": "KB-AI-001", "cwe_id": "CWE-77", "title": "LLM Prompt Injection / Unsanitized System Prompt Concatenation",
                "description": "User input concatenated directly into system prompt or tool-execution prompt without separation.",
                "severity": "high", "attack_vector": "code", "affected_software": "LLM / AI Applications",
                "detection_signature": r"""['"]role['"]\s*:\s*['"]system['"][\s\S]{0,120}(?:req\.|user_input|\+\s*input|f['"][^'"]*\{)""",
                "remediation": "Keep system instructions separate from user messages and validate all LLM tool outputs.",
                "confidence": 0.80, "tags": ["prompt-injection", "ai-security"],
            },
            {
                "id": "KB-AI-002", "cwe_id": "CWE-94", "title": "Unsandboxed Execution of LLM-Generated Code",
                "description": "Directly passing LLM/AI completion output to eval(), exec(), or subprocess.",
                "severity": "critical", "attack_vector": "code", "affected_software": "AI Agents / LLM Apps",
                "detection_signature": r"""(?:exec|eval)\s*\(\s*(?:response|completion|llm_output|ai_code)""",
                "remediation": "Execute generated code only inside ephemeral, network-isolated sandboxes.",
                "confidence": 0.90, "tags": ["rce", "ai-security", "eval"],
            },
        ]

        self.bulk_add(seed + extra_seed)


__all__ = ["VulnKnowledgeBase"]
