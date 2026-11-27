"""
Train & benchmark the GBDT + FT-Transformer Hybrid Stacking Meta-Classifier
on the cleaned CVEfixes datasets (v2/train.jsonl, val.jsonl, test.jsonl).

Strict split hygiene:
  - Trains ONLY on v2/train.jsonl (+ optional v2more/train.jsonl, never overlapping val/test repos)
  - Chooses blend weights & thresholds ONLY on v2/val.jsonl
  - Reports final generalization metrics ONCE on held-out v2/test.jsonl (unseen repos)
  - Exports lightweight portable models to ai/artifacts/hybrid_meta.json

Usage:
    backend\\venv\\Scripts\\python ai\\training\\train_hybrid_ml.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import torch
import torch.nn as nn
from sklearn.decomposition import PCA
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score

import lightgbm as lgb
import xgboost as xgb
from catboost import CatBoostClassifier

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "backend")]

from ai.hybrid_meta import (  # noqa: E402
    DEFAULT_ARTIFACT_PATH,
    EMBEDDING_PCA_DIMS,
    FULL_HYBRID_FEATURE_NAMES,
    TABULAR_FEATURE_NAMES,
    FTTransformerClassifier,
    build_feature_dict,
    extract_transformer_signals_batch,
)
from ai.ml_engine import FeatureExtractor  # noqa: E402
from scanner.code_analyzer import analyze_api_route  # noqa: E402
from scanner.opengrep import analyze_files as opengrep_analyze_files  # noqa: E402
from scanner.secret_scanner import scan_for_secrets  # noqa: E402


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh]


def metrics_at(probs: np.ndarray, labels: np.ndarray, threshold: float) -> Dict[str, Any]:
    preds = (probs >= threshold).astype(int)
    fp = int(((preds == 1) & (labels == 0)).sum())
    tn = int(((preds == 0) & (labels == 0)).sum())
    far = fp / (fp + tn) if (fp + tn) else 0.0
    ap = float(average_precision_score(labels, probs)) if len(set(labels.tolist())) > 1 else 0.0
    return {
        "threshold": round(float(threshold), 4),
        "precision": round(float(precision_score(labels, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(labels, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(labels, preds, zero_division=0)), 4),
        "false_alarm_rate": round(far, 4),
        "average_precision": round(ap, 4),
    }


def pair_accuracy(probs: np.ndarray, rows: List[Dict[str, Any]]) -> float:
    pairs: Dict[Any, Dict[int, float]] = {}
    for p, r in zip(probs, rows):
        if r.get("pair") is not None:
            pairs.setdefault(r["pair"], {})[int(r["label"])] = float(p)
    complete = [d for d in pairs.values() if len(d) == 2]
    if not complete:
        return 0.0
    wins = sum(1.0 if d[1] > d[0] else 0.5 if d[1] == d[0] else 0.0 for d in complete)
    return round(wins / len(complete), 4)


def pick_threshold_by_far(probs: np.ndarray, labels: np.ndarray, max_far: float = 0.12) -> float:
    clean = sorted((float(p) for p, y in zip(probs, labels) if y == 0), reverse=True)
    if not clean:
        return 0.5
    allowed = min(max(int(max_far * len(clean)), 0), len(clean) - 1)
    return float(clean[allowed] + 1e-5)


def _ext_for_row(row: Dict[str, Any]) -> str:
    lang = str(row.get("language", "")).lower()
    if lang == "python":
        return ".py"
    if lang == "typescript":
        return ".ts"
    return ".js"


def extract_dataset(
    rows: List[Dict[str, Any]],
    extractor: FeatureExtractor,
    use_transformer: bool,
    encoder_dir: Optional[Path] = None,
) -> Tuple[List[Dict[str, float]], np.ndarray, np.ndarray]:
    feat_dicts: List[Dict[str, float]] = []
    embs: List[List[float]] = []
    labels = np.array([int(r["label"]) for r in rows], dtype=np.int64)

    # Batch Opengrep AST/taint findings across rows when opengrep binary is installed
    og_by_idx: Dict[int, List[Dict[str, Any]]] = {}
    batch_files = {f"r{i}{_ext_for_row(r)}": r["code"] for i, r in enumerate(rows)}
    name_to_idx = {f"r{i}{_ext_for_row(r)}": i for i, r in enumerate(rows)}
    og_available = False
    for start in range(0, len(rows), 400):
        chunk = {k: batch_files[k] for k in list(batch_files.keys())[start:start + 400]}
        res = opengrep_analyze_files(chunk)
        if res.get("status") == "ok":
            og_available = True
            for f in res.get("findings", []):
                idx = name_to_idx.get(f.get("file"))
                if idx is not None:
                    og_by_idx.setdefault(idx, []).append(f)

    tsigs = (
        extract_transformer_signals_batch([r["code"] for r in rows], model_dir=encoder_dir, batch_size=32)
        if use_transformer
        else [None] * len(rows)
    )

    for idx, (r, tsig) in enumerate(zip(rows, tsigs)):
        code = r["code"]
        rules = [f for f in analyze_api_route(code) if f.get("id") != "api_looks_ok"]
        rules += scan_for_secrets(code, "sample")
        fd = build_feature_dict(
            code=code,
            rule_findings=rules,
            opengrep_findings=og_by_idx.get(idx, []) if og_available else None,
            transformer_signal=tsig,
            pca_mean=None,
            pca_components=None,
            extractor=extractor,
        )
        feat_dicts.append(fd)
        embs.append(tsig["embedding"] if tsig and tsig.get("embedding") else [])
    return (
        feat_dicts,
        np.array(embs, dtype=np.float32) if embs and embs[0] else np.zeros((len(rows), 0), dtype=np.float32),
        labels,
    )


def apply_pca_to_dicts(
    feat_dicts: List[Dict[str, float]],
    raw_embs: np.ndarray,
    pca: PCA,
) -> List[Dict[str, float]]:
    if raw_embs.shape[1] == 0:
        return feat_dicts
    projected = pca.transform(raw_embs)
    updated: List[Dict[str, float]] = []
    for fd, vec in zip(feat_dicts, projected):
        d = dict(fd)
        for i in range(min(EMBEDDING_PCA_DIMS, len(vec))):
            d[f"emb_pca_{i:02d}"] = float(vec[i])
        updated.append(d)
    return updated


def train_ft_transformer(
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    feature_names: List[str],
    epochs: int = 35,
) -> Tuple[Dict[str, Any], np.ndarray, List[float], List[float]]:
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    mean = X_tr.mean(axis=0)
    std = np.where(X_tr.std(axis=0) > 1e-6, X_tr.std(axis=0), 1.0)
    X_tr_n = torch.tensor((X_tr - mean) / std, dtype=torch.float32)
    X_val_n = torch.tensor((X_val - mean) / std, dtype=torch.float32, device=device)
    y_tr_t = torch.tensor(y_tr, dtype=torch.long)

    torch.manual_seed(42)
    model = FTTransformerClassifier(
        n_features=len(feature_names), d_token=32, n_layers=2, n_heads=4, dropout=0.15
    ).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-3)
    loss_fn = nn.CrossEntropyLoss()

    best_ap = -1.0
    best_state = None
    best_val_probs = None

    batch_size = 128
    for _epoch in range(epochs):
        model.train()
        perm = torch.randperm(X_tr_n.size(0))
        for start in range(0, X_tr_n.size(0), batch_size):
            idx = perm[start:start + batch_size]
            opt.zero_grad()
            logits = model(X_tr_n[idx].to(device))
            loss = loss_fn(logits, y_tr_t[idx].to(device))
            loss.backward()
            opt.step()

        model.eval()
        with torch.no_grad():
            val_probs = torch.softmax(model(X_val_n), dim=-1)[:, 1].cpu().numpy()
        ap = float(average_precision_score(y_val, val_probs)) if len(set(y_val.tolist())) > 1 else 0.0
        if ap > best_ap:
            best_ap = ap
            best_state = model.to_json_state()
            best_val_probs = val_probs

    return best_state, best_val_probs, mean.tolist(), std.tolist()


def train_track(
    track_name: str,
    feature_names: List[str],
    tr_dicts: List[Dict[str, float]],
    y_tr: np.ndarray,
    val_dicts: List[Dict[str, float]],
    y_val: np.ndarray,
    val_rows: List[Dict[str, Any]],
    te_dicts: List[Dict[str, float]],
    y_te: np.ndarray,
    te_rows: List[Dict[str, Any]],
) -> Dict[str, Any]:
    X_tr = np.array([[float(d.get(k, 0.0)) for k in feature_names] for d in tr_dicts], dtype=np.float32)
    X_val = np.array([[float(d.get(k, 0.0)) for k in feature_names] for d in val_dicts], dtype=np.float32)
    X_te = np.array([[float(d.get(k, 0.0)) for k in feature_names] for d in te_dicts], dtype=np.float32)

    # 1. LightGBM
    lgbm_clf = lgb.LGBMClassifier(
        n_estimators=120,
        max_depth=4,
        num_leaves=15,
        learning_rate=0.05,
        subsample_for_bin=1000,
        colsample_bytree=0.85,
        subsample=0.85,
        min_child_samples=15,
        verbose=-1,
        random_state=42,
    )
    lgbm_clf.fit(X_tr, y_tr)
    lgbm_val = lgbm_clf.predict_proba(X_val)[:, 1]
    lgbm_te = lgbm_clf.predict_proba(X_te)[:, 1]
    lgbm_str = lgbm_clf.booster_.model_to_string()

    # 2. XGBoost
    xgb_clf = xgb.XGBClassifier(
        n_estimators=120,
        max_depth=4,
        learning_rate=0.05,
        colsample_bytree=0.85,
        subsample=0.85,
        min_child_weight=5,
        eval_metric="logloss",
        random_state=42,
    )
    xgb_clf.fit(X_tr, y_tr)
    xgb_val = xgb_clf.predict_proba(X_val)[:, 1]
    xgb_te = xgb_clf.predict_proba(X_te)[:, 1]
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        xgb_tmp = tf.name
    try:
        xgb_clf.get_booster().save_model(xgb_tmp)
        xgb_json = json.loads(Path(xgb_tmp).read_text(encoding="utf-8"))
    finally:
        Path(xgb_tmp).unlink(missing_ok=True)

    # 3. CatBoost
    cb_clf = CatBoostClassifier(
        iterations=160,
        depth=4,
        learning_rate=0.05,
        l2_leaf_reg=5.0,
        verbose=0,
        random_seed=42,
    )
    cb_clf.fit(X_tr, y_tr)
    cb_val = cb_clf.predict_proba(X_val)[:, 1]
    cb_te = cb_clf.predict_proba(X_te)[:, 1]
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        cb_tmp = tf.name
    try:
        cb_clf.save_model(cb_tmp, format="json")
        cb_json = json.loads(Path(cb_tmp).read_text(encoding="utf-8"))
    finally:
        Path(cb_tmp).unlink(missing_ok=True)

    # 4. FT-Transformer
    ft_state, ft_val, s_mean, s_std = train_ft_transformer(X_tr, y_tr, X_val, y_val, feature_names)
    ft_model = FTTransformerClassifier.from_json_state(ft_state)
    X_te_norm = torch.tensor(
        (X_te - np.asarray(s_mean, dtype=np.float32)) / np.asarray(s_std, dtype=np.float32),
        dtype=torch.float32,
    )
    with torch.no_grad():
        ft_te = torch.softmax(ft_model(X_te_norm), dim=-1)[:, 1].numpy()

    # Select blend weights on validation AP + pair accuracy (no leakage from test)
    val_preds = {"lightgbm": lgbm_val, "xgboost": xgb_val, "catboost": cb_val, "ft_transformer": ft_val}
    te_preds = {"lightgbm": lgbm_te, "xgboost": xgb_te, "catboost": cb_te, "ft_transformer": ft_te}

    blend_weights = {}
    for name, pv in val_preds.items():
        ap = float(average_precision_score(y_val, pv))
        pa = pair_accuracy(pv, val_rows)
        blend_weights[name] = round(max(ap + pa - 0.8, 0.1), 4)

    total_w = sum(blend_weights.values())
    blend_val = sum(blend_weights[k] * val_preds[k] for k in blend_weights) / total_w
    blend_te = sum(blend_weights[k] * te_preds[k] for k in blend_weights) / total_w
    threshold = pick_threshold_by_far(blend_val, y_val, max_far=0.11)

    per_model_test = {
        k: {**metrics_at(te_preds[k], y_te, threshold), "pair_accuracy": pair_accuracy(te_preds[k], te_rows)}
        for k in te_preds
    }
    ensemble_test = {**metrics_at(blend_te, y_te, threshold), "pair_accuracy": pair_accuracy(blend_te, te_rows)}

    print(f"\n=== Track: {track_name} ({len(feature_names)} features) ===")
    for m_name, m_rep in {**per_model_test, "STACKED_ENSEMBLE": ensemble_test}.items():
        print(
            f"  {m_name:18s} | AP={m_rep['average_precision']:.4f} | pair_acc={m_rep['pair_accuracy']:.4f} "
            f"| recall={m_rep['recall']:.4f} | FAR={m_rep['false_alarm_rate']:.4f} | F1={m_rep['f1']:.4f}"
        )

    return {
        "feature_names": feature_names,
        "threshold": round(threshold, 6),
        "blend_weights": blend_weights,
        "scaler_mean": [round(x, 6) for x in s_mean],
        "scaler_std": [round(x, 6) for x in s_std],
        "lightgbm_model_str": lgbm_str,
        "xgboost_model_json": xgb_json,
        "catboost_model_json": cb_json,
        "ft_transformer": ft_state,
        "metrics": {
            "val_threshold": round(threshold, 6),
            "test_per_model": per_model_test,
            "test_ensemble": ensemble_test,
        },
    }


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Train GBDT + FT-Transformer Hybrid Meta-Classifier")
    parser.add_argument("--encoder-dir", default="", help="Path to fine-tuned CodeBERT/UniXcoder folder")
    parser.add_argument("--artifact-out", default=str(DEFAULT_ARTIFACT_PATH), help="Output JSON artifact path")
    args = parser.parse_args()

    encoder_dir = Path(args.encoder_dir) if args.encoder_dir else (ROOT / "ai" / "models" / "code-model")
    out_path = Path(args.artifact_out)

    data_v2 = ROOT / "ai" / "training" / "data" / "v2"
    data_more = ROOT / "ai" / "training" / "data" / "v2more"
    train_path = (data_more / "train.jsonl") if (data_more / "train.jsonl").exists() else (data_v2 / "train.jsonl")
    train_rows = load_jsonl(train_path)
    val_rows = load_jsonl(data_v2 / "val.jsonl")
    test_rows = load_jsonl(data_v2 / "test.jsonl")

    code_model_ready = (encoder_dir / "config.json").is_file()
    print(
        f"Training hybrid meta-classifier: train={len(train_rows)} ({train_path.parent.name}), "
        f"val={len(val_rows)}, test={len(test_rows)}, encoder={encoder_dir if code_model_ready else 'none'}"
    )

    ext = FeatureExtractor()
    tr_dicts, tr_embs, y_tr = extract_dataset(train_rows, ext, use_transformer=code_model_ready, encoder_dir=encoder_dir)
    val_dicts, val_embs, y_val = extract_dataset(val_rows, ext, use_transformer=code_model_ready, encoder_dir=encoder_dir)
    te_dicts, te_embs, y_te = extract_dataset(test_rows, ext, use_transformer=code_model_ready, encoder_dir=encoder_dir)

    tracks: Dict[str, Any] = {}
    tracks["tabular"] = train_track(
        "tabular", TABULAR_FEATURE_NAMES, tr_dicts, y_tr, val_dicts, y_val, val_rows, te_dicts, y_te, test_rows
    )

    pca_payload: Dict[str, Any] = {}
    if tr_embs.shape[1] > 0:
        pca = PCA(n_components=EMBEDDING_PCA_DIMS, random_state=42)
        pca.fit(tr_embs)
        tr_h = apply_pca_to_dicts(tr_dicts, tr_embs, pca)
        val_h = apply_pca_to_dicts(val_dicts, val_embs, pca)
        te_h = apply_pca_to_dicts(te_dicts, te_embs, pca)
        pca_payload = {
            "dims": EMBEDDING_PCA_DIMS,
            "mean": [round(float(x), 6) for x in pca.mean_.tolist()],
            "components": [[round(float(v), 6) for v in row] for row in pca.components_.tolist()],
        }
        tracks["full_hybrid"] = train_track(
            "full_hybrid", FULL_HYBRID_FEATURE_NAMES, tr_h, y_tr, val_h, y_val, val_rows, te_h, y_te, test_rows
        )

    artifact = {
        "metadata": {
            "train_source": f"{train_path.parent.name}/train.jsonl",
            "train_samples": len(train_rows),
            "val_samples": len(val_rows),
            "test_samples": len(test_rows),
            "codebert_base_used": code_model_ready,
            "encoder_dir": str(encoder_dir) if code_model_ready else None,
            "models": ["lightgbm", "xgboost", "catboost", "ft_transformer"],
        },
        "pca": pca_payload,
        "tracks": tracks,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(artifact), encoding="utf-8")
    size_kb = out_path.stat().st_size / 1024
    print(f"\nSaved portable hybrid meta artifact -> {out_path} ({size_kb:.1f} KB)")


if __name__ == "__main__":
    main()
