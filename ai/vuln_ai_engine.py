"""
VibeSecurity AI Vulnerability Engine — Main Orchestrator
=========================================================
Ties together every AI/ML sub-engine into a single unified interface
for vulnerability analysis, learning, prediction, and intelligence.
"""

import asyncio
import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .vuln_knowledge_base import VulnKnowledgeBase
from .ml_engine import VulnMLEngine
from .pattern_learner import PatternLearner
from .zero_day_detector import ZeroDayDetector
from .redact import redact

logger = logging.getLogger(__name__)


class VulnAIEngine:
    """Central orchestrator for all AI-powered vulnerability analysis."""

    def __init__(self, data_dir: Optional[str] = None):
        self.data_dir = data_dir or os.path.join(os.path.dirname(__file__), "data")
        os.makedirs(self.data_dir, exist_ok=True)

        logger.info("Initialising VulnAIEngine data_dir=%s", self.data_dir)

        # Sub-engines ----------------------------------------------------------
        self.knowledge_base = VulnKnowledgeBase(data_dir=self.data_dir)
        self.ml_engine = VulnMLEngine(model_dir=os.path.join(self.data_dir, "models"))
        self.pattern_learner = PatternLearner(db_path=os.path.join(self.data_dir, "patterns.db"))
        self.zero_day_detector = ZeroDayDetector(data_dir=self.data_dir)

        # Bookkeeping ----------------------------------------------------------
        self._total_analyses = 0
        self._total_findings = 0
        self._start_time = time.time()

    # ------------------------------------------------------------------
    # Full unified analysis
    # ------------------------------------------------------------------
    async def full_analysis(
        self,
        code: Optional[str] = None,
        url: Optional[str] = None,
        headers: Optional[dict] = None,
        js_bundles: Optional[list] = None,
        config: Optional[str] = None,
        dependencies: Optional[Any] = None,
        scan_type: str = "web",
        response_times: Optional[List[float]] = None,
        rule_findings: Optional[List[Dict[str, Any]]] = None,
        opengrep_findings: Optional[List[Dict[str, Any]]] = None,
        use_transformer: bool = False,
    ) -> dict:
        """Run **every** AI engine and merge the results.

        Returns a unified dict with deduplicated findings sorted by
        confidence, plus per-engine metadata.
        """
        start = time.time()
        self._total_analyses += 1

        # Combine js_bundles into code only for readable (non-minified) code;
        # minified production JS bundles trigger false positives on bundled React/library internals.
        effective_code = code
        if effective_code and scan_type == "web" and self._is_minified_bundle(effective_code):
            effective_code = None
        if not effective_code and js_bundles and scan_type != "web":
            effective_code = "\n".join(b for b in js_bundles if isinstance(b, str))[:200000]

        context = {
            "code": effective_code,
            "url": url,
            "headers": headers,
            "js_bundles": js_bundles,
            "config": config if isinstance(config, str) else (json.dumps(config) if config else None),
            "dependencies": dependencies,
            "scan_type": scan_type,
            "response_times": response_times,
            "rule_findings": rule_findings,
            "opengrep_findings": opengrep_findings,
            "use_transformer": use_transformer,
        }

        kb_results, ml_results, pattern_results, zeroday_results = await asyncio.gather(
            self._run_knowledge_base(context),
            self._run_ml_engine(context),
            self._run_pattern_learner(context),
            self._run_zero_day_detector(context),
            return_exceptions=True,
        )

        kb_results = self._safe_results(kb_results, "knowledge_base")
        ml_results = self._safe_results(ml_results, "ml_engine")
        pattern_results = self._safe_results(pattern_results, "pattern_learner")
        zeroday_results = self._safe_results(zeroday_results, "zero_day_detector")

        all_findings = (
            kb_results.get("findings", [])
            + ml_results.get("findings", [])
            + pattern_results.get("findings", [])
            + zeroday_results.get("findings", [])
        )

        # Suppress clear heuristic false positives when Hybrid Stacking + AST guards agree code is safe
        ml_summary = ml_results.get("ml_summary", {})
        all_findings, meta_suppressed = self._meta_filter_findings(
            all_findings, context, ml_summary, ml_results.get("code_features", {})
        )

        deduplicated = self._deduplicate_findings(all_findings)
        deduplicated.sort(key=lambda f: f.get("confidence", 0), reverse=True)

        self._total_findings += len(deduplicated)
        elapsed = time.time() - start

        return {
            "scan_type": scan_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "analysis_time_s": round(elapsed, 3),
            "total_findings": len(deduplicated),
            "findings": deduplicated,
            "ml_summary": ml_summary,
            "engine_metadata": {
                "knowledge_base": kb_results.get("metadata", {}),
                "ml_engine": ml_results.get("metadata", {}),
                "pattern_learner": pattern_results.get("metadata", {}),
                "zero_day_detector": zeroday_results.get("metadata", {}),
                "hybrid_meta_suppressed": meta_suppressed,
            },
        }

    # ------------------------------------------------------------------
    # Learning / feedback loop
    # ------------------------------------------------------------------
    async def learn_from_scan_result(self, scan_result: dict) -> dict:
        """Feed reviewed findings back into **all** learning sub-systems.

        This is for human feedback. Scans must not call it on their own output,
        or the models end up training on their own guesses. A finding with
        ``false_positive: True`` is learned as a mistake. A result with no
        findings is learned as a known-clean sample.
        """
        # Nothing containing credentials may reach disk
        scan_result = redact(scan_result)
        findings = [f for f in scan_result.get("findings", []) if not self._is_own_guess(f)]
        if scan_result.get("findings") and not findings:
            return {"status": "ignored", "reason": "only unreviewed ML findings were given"}
        confirmed_findings = [f for f in findings if not f.get("false_positive")]
        rejected = [f for f in findings if f.get("false_positive")]
        logger.info("Learning from feedback: %d confirmed, %d false positives",
                    len(confirmed_findings), len(rejected))

        results: Dict[str, Any] = {}

        # 1. Knowledge Base
        try:
            results["knowledge_base"] = await self.knowledge_base.learn(
                {**scan_result, "findings": confirmed_findings})
        except Exception as exc:
            logger.error("Knowledge base learning failed: %s", exc)
            results["knowledge_base"] = {"error": str(exc)}

        # 2. ML Engine
        try:
            # A sample made only of rejected findings is clean code
            ml_payload = {
                "code": scan_result.get("code"),
                "headers": scan_result.get("headers"),
                "config": scan_result.get("config"),
                "is_vulnerable": bool(confirmed_findings),
                "vulnerabilities": [
                    {
                        "type": f.get("category") or f.get("vuln_type") or f.get("id", "UNKNOWN"),
                        "severity": str(f.get("severity", "MEDIUM")).upper(),
                    }
                    for f in confirmed_findings
                ],
            }
            # Remove None keys so ml_engine doesn't extract from None
            ml_payload = {k: v for k, v in ml_payload.items() if v is not None}
            self.ml_engine.learn_from_scan(ml_payload)
            results["ml_engine"] = {"status": "learned", "samples": len(confirmed_findings)}
        except Exception as exc:
            logger.error("ML engine learning failed: %s", exc)
            results["ml_engine"] = {"error": str(exc)}

        # 3. Pattern Learner
        try:
            code_ctx = scan_result.get("code") or ""
            learned_actions = []
            for f in findings:
                confirmed = not bool(f.get("false_positive", False))
                pat_finding = {
                    "vuln_type": f.get("category") or f.get("vuln_type") or f.get("id", "unknown"),
                    "pattern_id": f.get("pattern_id") or f.get("signature_id"),
                }
                snippet = f.get("evidence") or code_ctx[:500]
                if snippet:
                    action = self.pattern_learner.learn_from_finding(pat_finding, str(snippet), confirmed)
                    learned_actions.append(action)
            results["pattern_learner"] = {"status": "learned", "actions": len(learned_actions)}
        except Exception as exc:
            logger.error("Pattern learner failed: %s", exc)
            results["pattern_learner"] = {"error": str(exc)}

        # 4. Zero-Day Detector
        try:
            results["zero_day_detector"] = await self.zero_day_detector.learn({
                **scan_result,
                "confirmed_findings": confirmed_findings,
                "false_positives": [f["id"] for f in rejected if f.get("id")]
                + list(scan_result.get("false_positives") or []),
            })
        except Exception as exc:
            logger.error("Zero-day learning failed: %s", exc)
            results["zero_day_detector"] = {"error": str(exc)}

        return results

    # ------------------------------------------------------------------
    # Intelligence query
    # ------------------------------------------------------------------
    async def get_vulnerability_intel(self, query: str, top_k: int = 10) -> dict:
        """Semantic search across the knowledge base."""
        logger.debug("Vulnerability intel query: %s", query)
        return await self.knowledge_base.search(query, top_k=top_k)

    # ------------------------------------------------------------------
    # Prediction (lightweight, no full scan)
    # ------------------------------------------------------------------
    async def predict_vulnerabilities(self, code: str) -> list:
        """Predict likely vulnerabilities without running a full scan."""
        predictions: list = []

        # ML prediction
        try:
            ml_res = self.ml_engine.analyze(code=code)
            for pred in ml_res.get("predicted_vulns", []):
                predictions.append({
                    "id": f"ml_pred_{pred['type'].lower().replace(' ', '_')}",
                    "title": f"ML Predicted Vulnerability: {pred['type']}",
                    "severity": str(ml_res.get("severity", "medium")).lower(),
                    "category": pred["type"],
                    "confidence": float(pred.get("probability", 0.5)),
                    "source": "ml_engine",
                    "sources": ["ml_engine"],
                })
        except Exception as exc:
            logger.error("ML prediction failed: %s", exc)

        # Pattern-based prediction
        try:
            pat_matches = self.pattern_learner.scan_with_learned_patterns(code)
            for m in pat_matches:
                predictions.append(self._normalize_pattern_match(m))
        except Exception as exc:
            logger.error("Pattern prediction failed: %s", exc)

        predictions = self._deduplicate_findings(predictions)
        predictions.sort(key=lambda p: p.get("confidence", 0), reverse=True)
        return predictions

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------
    def get_engine_stats(self) -> dict:
        """Aggregate stats from every sub-engine."""
        uptime = time.time() - self._start_time
        return {
            "uptime_s": round(uptime, 1),
            "total_analyses": self._total_analyses,
            "total_findings": self._total_findings,
            "sub_engines": {
                "knowledge_base": self.knowledge_base.get_statistics(),
                "ml_engine": self.ml_engine.get_model_stats(),
                "pattern_learner": self.pattern_learner.get_pattern_stats(),
                "zero_day_detector": self.zero_day_detector.get_stats(),
            },
        }

    # ------------------------------------------------------------------
    # Retraining
    # ------------------------------------------------------------------
    async def retrain_models(self) -> dict:
        """Trigger a full retrain across all sub-engines."""
        logger.info("Starting full model retrain...")
        results: dict = {}

        try:
            results["ml_engine"] = {"status": "ok", "detail": self.ml_engine.retrain()}
        except Exception as exc:
            logger.error("ML retrain failed: %s", exc)
            results["ml_engine"] = {"status": "error", "detail": str(exc)}

        try:
            disabled = self.pattern_learner.disable_weak_patterns()
            results["pattern_learner"] = {"status": "ok", "detail": {"disabled_weak_patterns": disabled}}
        except Exception as exc:
            logger.error("Pattern learner retrain failed: %s", exc)
            results["pattern_learner"] = {"status": "error", "detail": str(exc)}

        try:
            results["zero_day_detector"] = {"status": "ok", "detail": await self.zero_day_detector.retrain()}
        except Exception as exc:
            logger.error("Zero-day retrain failed: %s", exc)
            results["zero_day_detector"] = {"status": "error", "detail": str(exc)}

        return results

    @staticmethod
    def _is_minified_bundle(text: str) -> bool:
        lines = text.splitlines()
        if not lines:
            return False
        if (len(text) / len(lines)) > 300 or any(len(line) > 4000 for line in lines[:30]):
            return True
        return len(text) > 60_000 and ("_reactListening" in text or "__SECRET_INTERNALS_DO_NOT_USE" in text)

    @staticmethod
    def _is_own_guess(finding: dict) -> bool:
        """ML output is a guess until a person marks it as a false positive."""
        is_ml = finding.get("source") == "ml_engine" or str(finding.get("category", "")).startswith("ML ")
        return is_ml and not finding.get("false_positive")

    # ==================================================================
    # Private helpers
    # ==================================================================
    async def _run_knowledge_base(self, context: dict) -> dict:
        """Query the knowledge base for known vulnerability signatures."""
        try:
            findings = await self.knowledge_base.lookup(
                code=context.get("code"),
                url=context.get("url"),
                headers=context.get("headers"),
                dependencies=context.get("dependencies"),
            )
            return {
                "findings": findings if isinstance(findings, list) else [],
                "metadata": {"source": "knowledge_base", "matched": len(findings) if isinstance(findings, list) else 0},
            }
        except Exception as exc:
            logger.error("Knowledge-base lookup error: %s", exc)
            return {"findings": [], "metadata": {"source": "knowledge_base", "error": str(exc)}}

    async def _run_ml_engine(self, context: dict) -> dict:
        """Run ML anomaly detection and Hybrid Stacking Meta-Classifier (LightGBM/XGBoost/CatBoost/FT-Transformer)."""
        try:
            ml_res = self.ml_engine.analyze(
                code=context.get("code"),
                headers=context.get("headers"),
                config=context.get("config"),
                rule_findings=context.get("rule_findings"),
                opengrep_findings=context.get("opengrep_findings"),
                use_transformer=bool(context.get("use_transformer", False)),
            )
            findings: List[Dict[str, Any]] = []
            feats = ml_res.get("features") or {}
            meta = ml_res.get("meta_result") or {}

            for anom in ml_res.get("anomalies", []):
                sev = str(anom.get("severity") or ml_res.get("severity", "medium")).lower()
                findings.append({
                    "id": f"ml_{anom.get('type', 'anomaly')}",
                    "title": f"ML Anomaly: {anom.get('description', 'Unusual security pattern')}",
                    "severity": sev if sev in ("critical", "high", "medium", "low", "info") else "medium",
                    "category": "ML Anomaly Detection",
                    "technical_detail": anom.get("description", "Anomaly detected by Isolation Forest / feature analyzer."),
                    "business_impact": "Anomalous code or configuration patterns often indicate hidden vulnerabilities or unsafe practices.",
                    "evidence": f"Feature={anom.get('feature', 'vector')} Value={anom.get('value', anom.get('score', ''))}",
                    "confidence": float(anom.get("score") or ml_res.get("confidence", 0.6)),
                    "source": "ml_engine",
                    "sources": ["ml_engine"],
                })

            for novel in ml_res.get("novel_patterns", []):
                findings.append({
                    "id": f"ml_novel_{novel.get('id', 'pattern')}",
                    "title": f"Novel Risk Pattern: {novel.get('feature', 'unknown')}",
                    "severity": str(ml_res.get("severity", "medium")).lower(),
                    "category": "ML Novel Pattern",
                    "technical_detail": novel.get("description", ""),
                    "business_impact": "Statistically unusual high-risk code or HTTP behavior detected.",
                    "evidence": f"{novel.get('feature')}={novel.get('value')}",
                    "confidence": float(ml_res.get("anomaly_score", 0.65)),
                    "source": "ml_engine",
                    "sources": ["ml_engine"],
                    "is_zero_day": True,
                })

            # Surface high-confidence Hybrid Stacking detection only when backed by concrete unsafe sink signals
            meta_prob = float(meta.get("vulnerability_probability", 0.0)) if meta.get("available") else 0.0
            sink_signals = []
            if feats.get("sql_unsafe_interp") and not feats.get("sql_parameterized"):
                sink_signals.append(("SQL Injection", "sql_unsafe_interp"))
            if feats.get("cmdi_shell_sink") and not feats.get("cmdi_safe_exec"):
                sink_signals.append(("Command Injection", "cmdi_shell_sink"))
            if feats.get("xss_dom_sink") and not feats.get("xss_safe_guard"):
                sink_signals.append(("Cross-Site Scripting", "xss_dom_sink"))
            if feats.get("redirect_unsafe") and not feats.get("redirect_allowlist_guard"):
                sink_signals.append(("Open Redirect", "redirect_unsafe"))
            if feats.get("jwt_decode_unverified"):
                sink_signals.append(("Broken Authentication (Unverified JWT)", "jwt_decode_unverified"))
            if feats.get("ssrf_unsafe"):
                sink_signals.append(("Server-Side Request Forgery", "ssrf_unsafe"))
            if feats.get("path_unsafe") and not feats.get("path_basename_guard"):
                sink_signals.append(("Path Traversal", "path_unsafe"))

            if context.get("code") and meta.get("available") and meta_prob >= 0.64 and sink_signals:
                primary_cat, primary_feat = sink_signals[0]
                scores_txt = ", ".join(f"{k}={v:.2f}" for k, v in (meta.get("model_scores") or {}).items())
                findings.append({
                    "id": f"ml_hybrid_{primary_feat}",
                    "title": f"Hybrid Stacking ML High-Risk Detection: {primary_cat}",
                    "severity": "high",
                    "category": primary_cat,
                    "technical_detail": (
                        f"Stacked ensemble ({meta.get('track', 'tabular')}: {scores_txt}) scored "
                        f"vulnerability probability {meta_prob:.2f} with active signal {primary_feat}."
                    ),
                    "business_impact": "Multiple gradient-boosted and Transformer stacking models flagged an unguarded vulnerable sink.",
                    "evidence": f"score={meta_prob:.3f} ({scores_txt})",
                    "confidence": meta_prob,
                    "source": "ml_engine",
                    "sources": ["ml_engine", "hybrid_meta"],
                })

            return {
                "findings": findings,
                "code_features": feats,
                "ml_summary": {
                    "is_anomaly": ml_res.get("is_anomaly", False),
                    "anomaly_score": ml_res.get("anomaly_score", 0.0),
                    "predicted_severity": ml_res.get("severity", "INFO"),
                    "predicted_vulns": ml_res.get("predicted_vulns", []),
                    "ml_backend": ml_res.get("ml_backend", "builtin"),
                    "risk_probability": ml_res.get("risk_probability", 0.0),
                    "meta_result": meta,
                },
                "metadata": {"source": "ml_engine", "backend": ml_res.get("ml_backend", "builtin"), "detections": len(findings)},
            }
        except Exception as exc:
            logger.error("ML engine error: %s", exc)
            return {"findings": [], "metadata": {"source": "ml_engine", "error": str(exc)}}

    @staticmethod
    def _meta_filter_findings(
        findings: List[Dict[str, Any]],
        context: dict,
        ml_summary: dict,
        feats: dict,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Suppress noisy regex/heuristic false positives contradicted by Hybrid Stacking + AST guards."""
        if not context.get("code") or not feats:
            return findings, 0
        meta = ml_summary.get("meta_result") or {}
        if not meta.get("available"):
            return findings, 0
        prob = float(meta.get("vulnerability_probability", 1.0))

        kept: List[Dict[str, Any]] = []
        suppressed = 0
        for f in findings:
            fid = str(f.get("id", "")).lower()
            cat = str(f.get("category", "")).lower()
            src = str(f.get("source", "")).lower()
            text = f"{fid} {cat} {f.get('title', '')}".lower()

            # Never suppress findings produced by meta-stacking itself or confirmed secret scans
            if fid.startswith("ml_hybrid_") or "secret" in cat or "api key" in cat:
                kept.append(f)
                continue

            drop = False
            if prob < 0.68 and src in ("knowledge_base", "pattern_learner", "zero_day_detector"):
                if ("sql" in text) and feats.get("sql_parameterized") == 1.0 and not feats.get("sql_unsafe_interp") and not feats.get("ast_dynamic_sink_arg"):
                    drop = True
                elif ("command" in text or "cmd" in text or "shell" in text) and feats.get("cmdi_safe_exec") == 1.0 and not feats.get("cmdi_shell_sink"):
                    drop = True
                elif ("xss" in text or "innerhtml" in text) and feats.get("xss_safe_guard") == 1.0 and not feats.get("xss_dom_sink"):
                    drop = True
                elif ("redirect" in text) and feats.get("redirect_allowlist_guard") == 1.0 and prob < 0.65:
                    drop = True
                elif ("path" in text or "traversal" in text) and feats.get("path_basename_guard") == 1.0 and not feats.get("path_unsafe") and prob < 0.65:
                    drop = True

            if drop:
                suppressed += 1
            else:
                kept.append(f)
        return kept, suppressed

    async def _run_pattern_learner(self, context: dict) -> dict:
        """Run learned-pattern matching."""
        try:
            code = context.get("code") or ""
            if context.get("config"):
                code = f"{code}\n{context['config']}"
            if not code.strip():
                return {"findings": [], "metadata": {"source": "pattern_learner", "matches": 0}}

            matches = self.pattern_learner.scan_with_learned_patterns(code)
            findings = [self._normalize_pattern_match(m) for m in matches]
            return {
                "findings": findings,
                "metadata": {"source": "pattern_learner", "matches": len(findings)},
            }
        except Exception as exc:
            logger.error("Pattern learner error: %s", exc)
            return {"findings": [], "metadata": {"source": "pattern_learner", "error": str(exc)}}

    async def _run_zero_day_detector(self, context: dict) -> dict:
        """Run zero-day heuristic analysis."""
        try:
            findings = await self.zero_day_detector.analyze(
                code=context.get("code"),
                url=context.get("url"),
                headers=context.get("headers"),
                js_bundles=context.get("js_bundles"),
                config=context.get("config"),
                dependencies=context.get("dependencies"),
            )
            return {
                "findings": findings if isinstance(findings, list) else [],
                "metadata": {"source": "zero_day_detector", "alerts": len(findings) if isinstance(findings, list) else 0},
            }
        except Exception as exc:
            logger.error("Zero-day detector error: %s", exc)
            return {"findings": [], "metadata": {"source": "zero_day_detector", "error": str(exc)}}

    @staticmethod
    def _normalize_pattern_match(m: dict) -> dict:
        return {
            "id": f"learned_{m.get('signature_id', m.get('name', 'pattern'))}",
            "pattern_id": m.get("signature_id"),
            "title": f"Learned Pattern: {m.get('name', 'Vulnerability')}",
            "severity": str(m.get("severity", "medium")).lower(),
            "category": m.get("vuln_type", "Learned Pattern"),
            "cwe_id": m.get("cwe_id", ""),
            "technical_detail": m.get("description", ""),
            "business_impact": f"Matched adaptive security signature ({m.get('vuln_type', 'unknown')}).",
            "line": m.get("line"),
            "evidence": m.get("matched_text") or m.get("line_content", ""),
            "confidence": float(m.get("confidence", 0.6)),
            "source": "pattern_learner",
            "sources": ["pattern_learner"],
        }

    @staticmethod
    def _safe_results(result: Any, engine_name: str) -> dict:
        if isinstance(result, Exception):
            logger.error("Engine %s raised: %s", engine_name, result)
            return {"findings": [], "metadata": {"source": engine_name, "error": str(result)}}
        if not isinstance(result, dict):
            return {"findings": [], "metadata": {"source": engine_name}}
        return result

    @staticmethod
    def _deduplicate_findings(findings: list) -> list:
        """Remove duplicate findings, keeping the highest-confidence copy."""
        seen: dict = {}
        for finding in findings:
            vuln_type = finding.get("id") or finding.get("type") or finding.get("category", "unknown")
            location = finding.get("location") or finding.get("file") or finding.get("url") or ""
            line = finding.get("line") or finding.get("line_number") or ""
            key = f"{vuln_type}::{location}::{line}"

            if key not in seen:
                seen[key] = finding
            else:
                existing_conf = seen[key].get("confidence", 0)
                new_conf = finding.get("confidence", 0)
                existing_sources = seen[key].get("sources", [])
                new_sources = finding.get("sources", [])
                merged_sources = list(set(existing_sources + new_sources))
                if new_conf > existing_conf:
                    seen[key] = finding
                if merged_sources:
                    seen[key]["sources"] = merged_sources

        return list(seen.values())
