"""Train, calibrate and evaluate the URL classifier, and write a bundle the API loads.

Usage (from backend/):
    python -m ml.train_url_model --train data/train.csv --val data/val.csv --test data/test.csv \
        --url-col url --label-col label --dataset-name "PhishVN v3.1.1 Gold+Silver" \
        --out models/url_model.joblib

Each CSV needs a URL column and a binary label column (1 = phishing, 0 = benign; strings such as
'phishing'/'benign' are also accepted). Use the dataset's official split files where they exist.

Protocol (matches the project's research rules):
  * fit on train only;
  * calibrate (sigmoid or isotonic) and choose nothing else on validation;
  * thresholds are given on the command line (default 0.80 / 0.20) or chosen on validation with
    --pick-thresholds; the test split is scored exactly once and never used for tuning.
Features come from app.services.url_features.url_feature_vector, the same function the API uses.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.frozen import FrozenEstimator
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, brier_score_loss, confusion_matrix, log_loss,
                             precision_recall_fscore_support, roc_auc_score)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.services.url_features import FEATURE_NAMES, url_feature_vector  # noqa: E402

POSITIVE = {"1", "phishing", "phish", "malicious", "bad", "true", "yes"}


def load(path: str, url_col: str, label_col: str) -> tuple[np.ndarray, np.ndarray]:
    df = pd.read_csv(path)
    missing = {url_col, label_col} - set(df.columns)
    if missing:
        raise SystemExit(f"{path}: missing columns {missing}; found {list(df.columns)}")
    df = df.dropna(subset=[url_col, label_col])
    X = np.array([[url_feature_vector(str(u))[f] for f in FEATURE_NAMES] for u in df[url_col]], dtype=float)
    y = np.array([1 if str(v).strip().lower() in POSITIVE else 0 for v in df[label_col]])
    return X, y


def metrics(y: np.ndarray, p: np.ndarray, phish_t: float, safe_t: float) -> dict:
    decided = (p >= phish_t) | (p <= safe_t)
    pred = (p >= phish_t).astype(int)
    prec, rec, f1, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    out = {
        "n": int(len(y)), "positives": int(y.sum()),
        "roc_auc": float(roc_auc_score(y, p)) if len(set(y)) > 1 else None,
        "pr_auc": float(average_precision_score(y, p)) if len(set(y)) > 1 else None,
        "brier": float(brier_score_loss(y, p)), "log_loss": float(log_loss(y, np.clip(p, 1e-6, 1 - 1e-6), labels=[0, 1])),
        "phishing_threshold": phish_t, "safe_threshold": safe_t,
        "binary_at_phishing_threshold": {"precision": float(prec), "recall": float(rec), "f1": float(f1),
                                         "accuracy": float((pred == y).mean()), "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "coverage": float(decided.mean()), "abstained": int((~decided).sum()),
    }
    if decided.any():
        sel_pred = (p[decided] >= phish_t).astype(int)
        out["selective_accuracy"] = float((sel_pred == y[decided]).mean())
        sp, sr, sf, _ = precision_recall_fscore_support(y[decided], sel_pred, average="binary", zero_division=0)
        out["selective_phishing"] = {"precision": float(sp), "recall": float(sr), "f1": float(sf)}
    return out


def pick_thresholds(y: np.ndarray, p: np.ndarray, min_precision: float, max_fn_rate_safe: float) -> tuple[float, float]:
    """Validation only: lowest phishing threshold reaching min_precision; highest safe threshold keeping
    the share of phishing below it under max_fn_rate_safe."""
    phish_t = 0.8
    for t in np.round(np.arange(0.5, 0.99, 0.01), 2):
        pred = p >= t
        if pred.sum() and (y[pred] == 1).mean() >= min_precision:
            phish_t = float(t)
            break
    safe_t = 0.05
    for t in np.round(np.arange(0.05, 0.5, 0.01), 2):
        below = p <= t
        if below.sum() and (y[below] == 1).mean() <= max_fn_rate_safe:
            safe_t = float(t)
    return phish_t, min(safe_t, phish_t - 0.05)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train", required=True)
    ap.add_argument("--val", required=True)
    ap.add_argument("--test")
    ap.add_argument("--url-col", default="url")
    ap.add_argument("--label-col", default="label")
    ap.add_argument("--calibration", choices=["sigmoid", "isotonic"], default="sigmoid")
    ap.add_argument("--phishing-threshold", type=float, default=0.80)
    ap.add_argument("--safe-threshold", type=float, default=0.20)
    ap.add_argument("--pick-thresholds", action="store_true", help="choose thresholds on validation instead")
    ap.add_argument("--min-precision", type=float, default=0.9)
    ap.add_argument("--max-phish-share-safe", type=float, default=0.01)
    ap.add_argument("--dataset-name", default="unspecified dataset")
    ap.add_argument("--out", default="models/url_model.joblib")
    ap.add_argument("--report", default="models/url_model_report.json")
    a = ap.parse_args()

    Xtr, ytr = load(a.train, a.url_col, a.label_col)
    Xva, yva = load(a.val, a.url_col, a.label_col)
    print(f"train {len(ytr)} ({ytr.sum()} phishing) | val {len(yva)} ({yva.sum()} phishing)")
    if yva.sum() < 30:
        print(f"WARNING: validation has only {yva.sum()} phishing examples; calibration and thresholds will be uncertain.")

    base = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced"))
    base.fit(Xtr, ytr)
    cal = CalibratedClassifierCV(FrozenEstimator(base), method=a.calibration)
    cal.fit(Xva, yva)

    p_va = cal.predict_proba(Xva)[:, 1]
    if a.pick_thresholds:
        phish_t, safe_t = pick_thresholds(yva, p_va, a.min_precision, a.max_phish_share_safe)
    else:
        phish_t, safe_t = a.phishing_threshold, a.safe_threshold
    report = {
        "created_at": datetime.now(timezone.utc).isoformat(), "dataset": a.dataset_name, "features": FEATURE_NAMES,
        "calibration": a.calibration, "uncalibrated_validation": metrics(yva, base.predict_proba(Xva)[:, 1], phish_t, safe_t),
        "validation": metrics(yva, p_va, phish_t, safe_t),
    }
    if a.test:
        Xte, yte = load(a.test, a.url_col, a.label_col)
        report["test_locked_single_run"] = metrics(yte, cal.predict_proba(Xte)[:, 1], phish_t, safe_t)

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({
        "model": cal, "feature_names": FEATURE_NAMES, "phishing_threshold": phish_t, "safe_threshold": safe_t,
        "name": f"logreg-{a.calibration}-url", "metadata": {"dataset": a.dataset_name, "created_at": report["created_at"],
                                                            "validation_pr_auc": report["validation"]["pr_auc"]},
    }, a.out)
    Path(a.report).write_text(json.dumps(report, indent=2))
    print(json.dumps({k: report[k] for k in report if k in ("validation", "test_locked_single_run")}, indent=2))
    print(f"\nSaved model → {a.out}\nSaved report → {a.report}\n"
          "Report phishing recall, precision, PR-AUC, coverage and abstention alongside accuracy.")


if __name__ == "__main__":
    main()
