"""
Hybrid Stacking Meta-Classifier (LightGBM + XGBoost + CatBoost + FT-Transformer)
================================================================================
Combines:
  1. Rich AST, sink-vs-guard contrast, and entropy features (FeatureExtractor)
  2. Static rule flags (code_analyzer + secret_scanner)
  3. Opengrep AST/taint finding counts (when supplied / available)
  4. HTTP security header flags
  5. Optional CodeBERT / UniXcoder score + 16-dim PCA embedding projection

Provides two stacked tracks stored in JSON/portable formats (no pickle):
  - ``tabular``: runs on CPU in <1ms using (1)-(4) even without PyTorch weights
  - ``full_hybrid``: runs (1)-(5) when a local transformer encoder is active
"""
from __future__ import annotations

import json
import logging
import math
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import numpy as np  # type: ignore
except ImportError:
    np = None  # type: ignore

try:
    import lightgbm as lgb  # type: ignore
except ImportError:
    lgb = None  # type: ignore

try:
    import xgboost as xgb  # type: ignore
except ImportError:
    xgb = None  # type: ignore

try:
    from catboost import CatBoostClassifier  # type: ignore
except ImportError:
    CatBoostClassifier = None  # type: ignore

try:
    import torch  # type: ignore
    import torch.nn as nn  # type: ignore
except ImportError:
    torch = None  # type: ignore
    nn = None  # type: ignore

from .ml_engine import FeatureExtractor

logger = logging.getLogger(__name__)

_ROOT = Path(__file__).resolve().parent.parent
_BACKEND_DIR = _ROOT / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.append(str(_BACKEND_DIR))

DEFAULT_ARTIFACT_PATH = Path(__file__).resolve().parent / "artifacts" / "hybrid_meta.json"
DEFAULT_TRANSFORMER_DIR = Path(__file__).resolve().parent / "models" / "code-model"
EMBEDDING_PCA_DIMS = 16

CODE_TABULAR_KEYS: List[str] = [
    "line_count",
    "avg_line_length",
    "dangerous_function_count",
    "input_handling_count",
    "auth_check_present",
    "encryption_used",
    "hardcoded_secrets_count",
    "sql_query_count",
    "eval_usage",
    "exec_usage",
    "innerHTML_usage",
    "user_input_sinks",
    "sanitization_present",
    "error_handling_coverage",
    "comment_ratio",
    "complexity_score",
    "import_count",
    "dangerous_import_count",
    "file_operation_count",
    "network_call_count",
    "crypto_usage_weak",
    "crypto_usage_strong",
    "ast_parsed",
    "ast_call_count",
    "ast_dynamic_sink_arg",
    "ast_safe_subprocess",
    "ast_literal_eval_or_json",
    "sql_unsafe_interp",
    "sql_parameterized",
    "cmdi_shell_sink",
    "cmdi_safe_exec",
    "xss_dom_sink",
    "xss_safe_guard",
    "redirect_unsafe",
    "redirect_allowlist_guard",
    "path_unsafe",
    "path_basename_guard",
    "ssrf_unsafe",
    "jwt_decode_unverified",
    "idor_unscoped",
    "shannon_entropy",
    "max_line_length",
    "hex_escape_count",
    "base64_blob_count",
]

RULE_FEATURE_KEYS: List[str] = [
    "rule_total",
    "rule_critical",
    "rule_high",
    "rule_medium",
    "rule_secret_count",
    "has_rule_sqli",
    "has_rule_cmdi",
    "has_rule_xss",
    "has_rule_auth",
    "has_rule_ssrf",
    "has_rule_redirect",
    "has_rule_idor",
    "has_rule_jwt",
    "has_rule_path",
]

OPENGREP_FEATURE_KEYS: List[str] = [
    "og_ran",
    "og_total",
    "og_critical",
    "og_high",
    "og_medium",
]

HTTP_FEATURE_KEYS: List[str] = [
    "has_http_headers",
    "security_headers_count",
    "missing_critical_headers",
    "csp_present",
    "hsts_present",
    "cors_wildcard",
    "cookie_flags_secure",
    "csp_unsafe_inline_script",
    "samesite_missing",
]

TRANSFORMER_FEATURE_KEYS: List[str] = [
    "has_transformer",
    "transformer_vuln_prob",
    "transformer_margin",
    *[f"emb_pca_{i:02d}" for i in range(EMBEDDING_PCA_DIMS)],
]

TABULAR_FEATURE_NAMES: List[str] = (
    CODE_TABULAR_KEYS + RULE_FEATURE_KEYS + OPENGREP_FEATURE_KEYS + HTTP_FEATURE_KEYS
)
FULL_HYBRID_FEATURE_NAMES: List[str] = TABULAR_FEATURE_NAMES + TRANSFORMER_FEATURE_KEYS


# ---------------------------------------------------------------------------
# FT-Transformer (Feature Tokenizer + Transformer) for Tabular & Stacking
# ---------------------------------------------------------------------------

if nn is not None and torch is not None:

    class FTTransformerClassifier(nn.Module):
        """Lightweight Feature Tokenizer + Transformer (FT-Transformer) for tabular inputs."""

        def __init__(
            self,
            n_features: int,
            d_token: int = 32,
            n_layers: int = 2,
            n_heads: int = 4,
            dropout: float = 0.15,
        ):
            super().__init__()
            self.n_features = n_features
            self.d_token = d_token
            self.n_layers = n_layers
            self.n_heads = n_heads
            self.feat_weight = nn.Parameter(torch.randn(n_features, d_token) * 0.05)
            self.feat_bias = nn.Parameter(torch.zeros(n_features, d_token))
            self.cls_token = nn.Parameter(torch.randn(1, 1, d_token) * 0.02)
            encoder_layer = nn.TransformerEncoderLayer(
                d_model=d_token,
                nhead=n_heads,
                dim_feedforward=d_token * 2,
                dropout=dropout,
                activation="gelu",
                batch_first=True,
                norm_first=True,
            )
            self.encoder = nn.TransformerEncoder(
                encoder_layer, num_layers=n_layers, enable_nested_tensor=False
            )
            self.head = nn.Sequential(
                nn.LayerNorm(d_token),
                nn.Linear(d_token, 2),
            )

        def forward(self, x: "torch.Tensor") -> "torch.Tensor":
            tokens = x.unsqueeze(-1) * self.feat_weight.unsqueeze(0) + self.feat_bias.unsqueeze(0)
            cls = self.cls_token.expand(x.size(0), -1, -1)
            seq = torch.cat([cls, tokens], dim=1)
            encoded = self.encoder(seq)
            return self.head(encoded[:, 0, :])

        def to_json_state(self) -> Dict[str, Any]:
            return {
                "n_features": self.n_features,
                "d_token": self.d_token,
                "n_layers": self.n_layers,
                "n_heads": self.n_heads,
                "state_dict": {k: v.detach().cpu().tolist() for k, v in self.state_dict().items()},
            }

        @classmethod
        def from_json_state(cls, payload: Dict[str, Any]) -> "FTTransformerClassifier":
            model = cls(
                n_features=int(payload["n_features"]),
                d_token=int(payload.get("d_token", 32)),
                n_layers=int(payload.get("n_layers", 2)),
                n_heads=int(payload.get("n_heads", 4)),
            )
            loaded_sd = {k: torch.tensor(v, dtype=torch.float32) for k, v in payload["state_dict"].items()}
            model.load_state_dict(loaded_sd)
            model.eval()
            return model

else:
    FTTransformerClassifier = None  # type: ignore


# ---------------------------------------------------------------------------
# Lazy CodeBERT / UniXcoder Encoder Extractor
# ---------------------------------------------------------------------------

_TRANSFORMER_CACHE: Dict[str, Any] = {}
_SIGNAL_MEMO: Dict[str, Optional[Dict[str, Any]]] = {}


def _get_transformer_bundle(model_dir: Optional[Path] = None):
    if torch is None or os.getenv("CODE_MODEL_ENABLED", "1") == "0":
        return None
    folder = Path(model_dir or os.getenv("CODE_MODEL_PATH") or DEFAULT_TRANSFORMER_DIR)
    key = str(folder)
    if key not in _TRANSFORMER_CACHE:
        if not (folder / "config.json").is_file():
            _TRANSFORMER_CACHE[key] = None
            return None
        try:
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            max_len = 384
            vibe_path = folder / "vibe.json"
            if vibe_path.is_file():
                max_len = int(json.loads(vibe_path.read_text(encoding="utf-8")).get("max_length", 384))
            tok = AutoTokenizer.from_pretrained(folder, local_files_only=True)
            mdl = AutoModelForSequenceClassification.from_pretrained(folder, local_files_only=True)
            device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
            mdl.to(device).eval()
            _TRANSFORMER_CACHE[key] = (tok, mdl, device, max_len)
        except Exception as exc:
            logger.debug("Transformer embedding extractor unavailable: %s", exc)
            _TRANSFORMER_CACHE[key] = None
            return None
    return _TRANSFORMER_CACHE.get(key)


def extract_transformer_signals_batch(
    codes: Sequence[str],
    model_dir: Optional[Path] = None,
    batch_size: int = 32,
) -> List[Optional[Dict[str, Any]]]:
    """Batched CodeBERT/UniXcoder extraction for fast training & batch scoring."""
    cached = _get_transformer_bundle(model_dir)
    if cached is None:
        return [None] * len(codes)
    tok, mdl, device, max_len = cached
    results: List[Optional[Dict[str, Any]]] = [None] * len(codes)
    non_empty = [(idx, c[:4000]) for idx, c in enumerate(codes) if c and c.strip()]
    if not non_empty:
        return results
    try:
        for start in range(0, len(non_empty), batch_size):
            batch = non_empty[start:start + batch_size]
            batch_texts = [t for _, t in batch]
            inputs = tok(batch_texts, truncation=True, max_length=max_len, padding=True, return_tensors="pt")
            inputs = {k: v.to(device) for k, v in inputs.items()}
            with torch.no_grad():
                out = mdl(**inputs, output_hidden_states=True)
                logits = out.logits.float()
                probs = torch.softmax(logits, dim=-1)
                last_hidden = out.hidden_states[-1].float()
                attn = inputs.get("attention_mask")
                if attn is not None:
                    mask = attn.unsqueeze(-1).float()
                    pooled = (last_hidden * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1.0)
                else:
                    pooled = last_hidden.mean(dim=1)
                embs = pooled.detach().cpu().tolist()
                probs_l = probs.detach().cpu().tolist()
                logits_l = logits.detach().cpu().tolist()
            for (orig_idx, _), p_row, l_row, emb in zip(batch, probs_l, logits_l, embs):
                prob = float(p_row[1]) if len(p_row) >= 2 else float(p_row[0])
                margin = float(l_row[1] - l_row[0]) if len(l_row) >= 2 else float(l_row[0])
                results[orig_idx] = {"prob": prob, "margin": margin, "embedding": emb}
    except Exception as exc:
        logger.debug("Batch transformer extraction failed: %s", exc)
    return results


def extract_transformer_signal(
    code: str,
    model_dir: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """
    Extract CodeBERT/UniXcoder classification probability, logit margin, and pooled embedding.
    Returns None quickly if PyTorch/transformers or local weights are unavailable.
    """
    if not code or not code.strip():
        return None
    import hashlib
    memo_key = f"{model_dir or ''}:{hashlib.sha1(code[:4000].encode('utf-8', 'replace')).hexdigest()}"
    if memo_key in _SIGNAL_MEMO:
        return _SIGNAL_MEMO[memo_key]
    res = extract_transformer_signals_batch([code], model_dir=model_dir, batch_size=1)[0]
    if len(_SIGNAL_MEMO) >= 256:
        _SIGNAL_MEMO.clear()
    _SIGNAL_MEMO[memo_key] = res
    return res


# ---------------------------------------------------------------------------
# Feature Fusion Builder
# ---------------------------------------------------------------------------

def _safe_rule_scan(code: str) -> List[Dict[str, Any]]:
    try:
        from scanner.code_analyzer import analyze_api_route
        from scanner.secret_scanner import scan_for_secrets

        findings = [f for f in analyze_api_route(code) if f.get("id") != "api_looks_ok"]
        findings.extend(scan_for_secrets(code, "meta"))
        return findings
    except Exception:
        return []


def build_feature_dict(
    *,
    code: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    config: Optional[str] = None,
    rule_findings: Optional[List[Dict[str, Any]]] = None,
    opengrep_findings: Optional[List[Dict[str, Any]]] = None,
    transformer_signal: Optional[Dict[str, Any]] = None,
    pca_mean: Optional[Sequence[float]] = None,
    pca_components: Optional[Sequence[Sequence[float]]] = None,
    extractor: Optional[FeatureExtractor] = None,
) -> Dict[str, float]:
    """Build unified numeric feature dictionary combining AST, rules, Opengrep, HTTP, and Transformer."""
    ext = extractor or FeatureExtractor()
    features: Dict[str, float] = {k: 0.0 for k in FULL_HYBRID_FEATURE_NAMES}

    if code:
        cf = ext.extract_code_features(code)
        for k in CODE_TABULAR_KEYS:
            features[k] = float(cf.get(k, 0.0))

    if headers:
        hf = ext.extract_http_features(headers, 200, "")
        features["has_http_headers"] = 1.0
        for k in HTTP_FEATURE_KEYS:
            if k != "has_http_headers":
                features[k] = float(hf.get(k, 0.0))

    # Rule flags
    r_list = rule_findings if rule_findings is not None else (_safe_rule_scan(code) if code else [])
    for rf in r_list:
        rid = str(rf.get("id") or rf.get("pattern_id") or "").lower()
        sev = str(rf.get("severity", "info")).lower()
        cat = str(rf.get("category", "")).lower()
        if rid == "api_looks_ok":
            continue
        features["rule_total"] += 1.0
        if sev == "critical":
            features["rule_critical"] += 1.0
        elif sev == "high":
            features["rule_high"] += 1.0
        elif sev == "medium":
            features["rule_medium"] += 1.0
        if rf.get("pattern_id") or "secret" in cat or "api key" in cat or "credential" in cat:
            features["rule_secret_count"] += 1.0
        if "sql" in rid or "sqli" in rid or "sql" in cat:
            features["has_rule_sqli"] = 1.0
        if "command" in rid or "cmdi" in rid or "shell" in rid or "command" in cat:
            features["has_rule_cmdi"] = 1.0
        if "xss" in rid or "innerhtml" in rid or "xss" in cat:
            features["has_rule_xss"] = 1.0
        if "auth" in rid or "authentication" in cat:
            features["has_rule_auth"] = 1.0
        if "ssrf" in rid or "ssrf" in cat:
            features["has_rule_ssrf"] = 1.0
        if "redirect" in rid or "redirect" in cat:
            features["has_rule_redirect"] = 1.0
        if "idor" in rid or "unfiltered_query" in rid or "idor" in cat:
            features["has_rule_idor"] = 1.0
        if "jwt" in rid:
            features["has_rule_jwt"] = 1.0
        if "path" in rid or "traversal" in rid:
            features["has_rule_path"] = 1.0

    # Opengrep AST/taint findings
    if opengrep_findings is not None:
        features["og_ran"] = 1.0
        for og in opengrep_findings:
            sev = str(og.get("severity", "info")).lower()
            features["og_total"] += 1.0
            if sev == "critical":
                features["og_critical"] += 1.0
            elif sev == "high":
                features["og_high"] += 1.0
            elif sev == "medium":
                features["og_medium"] += 1.0

    # CodeBERT / UniXcoder probability + PCA embedding
    if transformer_signal and transformer_signal.get("embedding"):
        features["has_transformer"] = 1.0
        features["transformer_vuln_prob"] = float(transformer_signal.get("prob", 0.5))
        features["transformer_margin"] = float(transformer_signal.get("margin", 0.0))
        emb = transformer_signal["embedding"]
        if np is not None and pca_mean is not None and pca_components is not None:
            vec = np.asarray(emb, dtype=np.float32)
            mean_v = np.asarray(pca_mean, dtype=np.float32)
            comp_m = np.asarray(pca_components, dtype=np.float32)
            if vec.shape[0] == mean_v.shape[0] and comp_m.shape[1] == vec.shape[0]:
                proj = (vec - mean_v) @ comp_m.T
                for i in range(min(EMBEDDING_PCA_DIMS, len(proj))):
                    features[f"emb_pca_{i:02d}"] = float(proj[i])
        else:
            for i in range(min(EMBEDDING_PCA_DIMS, len(emb))):
                features[f"emb_pca_{i:02d}"] = float(emb[i])

    return features


# ---------------------------------------------------------------------------
# Stacking Meta-Classifier Wrapper (Loads LightGBM, XGBoost, CatBoost, FT-Transformer)
# ---------------------------------------------------------------------------

def _load_lgb_booster(model_str: Optional[str]):
    if not model_str or lgb is None:
        return None
    try:
        return lgb.Booster(model_str=model_str)
    except Exception as exc:
        logger.debug("LightGBM load failed: %s", exc)
        return None


def _load_xgb_booster(model_json: Optional[Dict[str, Any]]):
    if not model_json or xgb is None:
        return None
    try:
        booster = xgb.Booster()
        booster.load_model(bytearray(json.dumps(model_json), "utf-8"))
        return booster
    except Exception as exc:
        logger.debug("XGBoost load failed: %s", exc)
        return None


def _load_catboost_model(model_json: Optional[Dict[str, Any]]):
    if not model_json or CatBoostClassifier is None:
        return None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            json.dump(model_json, tmp)
            tmp_path = tmp.name
        try:
            cb = CatBoostClassifier()
            cb.load_model(tmp_path, format="json")
            return cb
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    except Exception as exc:
        logger.debug("CatBoost JSON load failed: %s", exc)
        return None


def _load_ft_model(payload: Optional[Dict[str, Any]]):
    if not payload or FTTransformerClassifier is None:
        return None
    try:
        return FTTransformerClassifier.from_json_state(payload)
    except Exception as exc:
        logger.debug("FT-Transformer load failed: %s", exc)
        return None


class _TrackEnsemble:
    """Loaded ensemble of (LightGBM + XGBoost + CatBoost + FT-Transformer) for one feature track."""

    def __init__(self, spec: Dict[str, Any]):
        self.feature_names: List[str] = list(spec.get("feature_names", []))
        self.threshold: float = float(spec.get("threshold", 0.5))
        self.weights: Dict[str, float] = dict(spec.get("blend_weights", {}))
        self.scaler_mean: List[float] = list(spec.get("scaler_mean", [0.0] * len(self.feature_names)))
        self.scaler_std: List[float] = list(spec.get("scaler_std", [1.0] * len(self.feature_names)))
        self.metrics: Dict[str, Any] = dict(spec.get("metrics", {}))

        self.lgbm = _load_lgb_booster(spec.get("lightgbm_model_str"))
        self.xgb = _load_xgb_booster(spec.get("xgboost_model_json"))
        self.catboost = _load_catboost_model(spec.get("catboost_model_json"))
        self.ft = _load_ft_model(spec.get("ft_transformer"))

    @property
    def active_models(self) -> List[str]:
        names = []
        if self.lgbm is not None:
            names.append("lightgbm")
        if self.xgb is not None:
            names.append("xgboost")
        if self.catboost is not None:
            names.append("catboost")
        if self.ft is not None:
            names.append("ft_transformer")
        return names

    def predict_proba(self, feat_dict: Dict[str, float]) -> Tuple[float, Dict[str, float]]:
        if np is None or not self.feature_names:
            return 0.5, {}
        vec = np.array([[float(feat_dict.get(k, 0.0)) for k in self.feature_names]], dtype=np.float32)
        scores: Dict[str, float] = {}

        if self.lgbm is not None:
            try:
                p = float(self.lgbm.predict(vec)[0])
                scores["lightgbm"] = max(0.0, min(1.0, p))
            except Exception as exc:
                logger.debug("lgbm predict err: %s", exc)

        if self.xgb is not None and xgb is not None:
            try:
                dm = xgb.DMatrix(vec)
                p = float(self.xgb.predict(dm)[0])
                scores["xgboost"] = max(0.0, min(1.0, p))
            except Exception as exc:
                logger.debug("xgb predict err: %s", exc)

        if self.catboost is not None:
            try:
                p = float(self.catboost.predict_proba(vec)[0][1])
                scores["catboost"] = max(0.0, min(1.0, p))
            except Exception as exc:
                logger.debug("catboost predict err: %s", exc)

        if self.ft is not None and torch is not None:
            try:
                mean_arr = np.asarray(self.scaler_mean, dtype=np.float32)
                std_arr = np.asarray(self.scaler_std, dtype=np.float32)
                normed = (vec - mean_arr) / np.where(std_arr > 1e-6, std_arr, 1.0)
                with torch.no_grad():
                    logits = self.ft(torch.from_numpy(normed))
                    p = float(torch.softmax(logits, dim=-1)[0, 1].item())
                scores["ft_transformer"] = max(0.0, min(1.0, p))
            except Exception as exc:
                logger.debug("ft predict err: %s", exc)

        if not scores:
            return 0.5, {}

        total_w = 0.0
        weighted_sum = 0.0
        for name, val in scores.items():
            w = float(self.weights.get(name, 1.0))
            weighted_sum += w * val
            total_w += w
        blended = weighted_sum / total_w if total_w > 0 else sum(scores.values()) / len(scores)
        return round(blended, 4), {k: round(v, 4) for k, v in scores.items()}


class HybridMetaClassifier:
    """
    Stacking meta-classifier combining static rule flags, Opengrep counts,
    HTTP headers, rich AST/entropy features, and optional CodeBERT/UniXcoder embeddings.
    """

    def __init__(self, artifact_path: Optional[Path] = None):
        self.artifact_path = Path(artifact_path or DEFAULT_ARTIFACT_PATH)
        self.extractor = FeatureExtractor()
        self.pca_mean: Optional[List[float]] = None
        self.pca_components: Optional[List[List[float]]] = None
        self.tabular: Optional[_TrackEnsemble] = None
        self.full_hybrid: Optional[_TrackEnsemble] = None
        self.metadata: Dict[str, Any] = {}
        self._load_artifact()

    def _load_artifact(self) -> None:
        if not self.artifact_path.is_file():
            return
        try:
            payload = json.loads(self.artifact_path.read_text(encoding="utf-8"))
            self.metadata = dict(payload.get("metadata", {}))
            pca = payload.get("pca") or {}
            self.pca_mean = pca.get("mean")
            self.pca_components = pca.get("components")
            tracks = payload.get("tracks") or {}
            if tracks.get("tabular"):
                self.tabular = _TrackEnsemble(tracks["tabular"])
            if tracks.get("full_hybrid"):
                self.full_hybrid = _TrackEnsemble(tracks["full_hybrid"])
            logger.info(
                "HybridMetaClassifier loaded from %s (tabular=%s, full_hybrid=%s)",
                self.artifact_path.name,
                self.tabular.active_models if self.tabular else [],
                self.full_hybrid.active_models if self.full_hybrid else [],
            )
        except Exception as exc:
            logger.warning("Failed to load HybridMetaClassifier artifact: %s", exc)

    @property
    def is_available(self) -> bool:
        return bool(
            (self.tabular and self.tabular.active_models)
            or (self.full_hybrid and self.full_hybrid.active_models)
        )

    def classify(
        self,
        *,
        code: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        config: Optional[str] = None,
        rule_findings: Optional[List[Dict[str, Any]]] = None,
        opengrep_findings: Optional[List[Dict[str, Any]]] = None,
        use_transformer: bool = True,
    ) -> Dict[str, Any]:
        """Classify whether an input represents a real vulnerability vs false positive / clean code."""
        t_sig = None
        if use_transformer and code and self.full_hybrid and self.full_hybrid.active_models:
            t_sig = extract_transformer_signal(code)

        feats = build_feature_dict(
            code=code,
            headers=headers,
            config=config,
            rule_findings=rule_findings,
            opengrep_findings=opengrep_findings,
            transformer_signal=t_sig,
            pca_mean=self.pca_mean,
            pca_components=self.pca_components,
            extractor=self.extractor,
        )

        # Pick full_hybrid track when transformer embedding is present, otherwise fast tabular track
        if t_sig is not None and self.full_hybrid and self.full_hybrid.active_models:
            ensemble = self.full_hybrid
            track = "full_hybrid"
        elif self.tabular and self.tabular.active_models:
            ensemble = self.tabular
            track = "tabular"
        else:
            return {
                "available": False,
                "track": "none",
                "is_vulnerable": False,
                "vulnerability_probability": 0.0,
                "false_positive_probability": 1.0,
                "threshold": 0.5,
                "model_scores": {},
                "active_models": [],
            }

        prob, scores = ensemble.predict_proba(feats)
        if t_sig is not None:
            scores["codebert_base"] = round(float(t_sig["prob"]), 4)

        return {
            "available": True,
            "track": track,
            "is_vulnerable": prob >= ensemble.threshold,
            "vulnerability_probability": prob,
            "false_positive_probability": round(1.0 - prob, 4),
            "threshold": round(ensemble.threshold, 4),
            "model_scores": scores,
            "active_models": ensemble.active_models,
            "features": feats,
        }
