"""Optional URL classifier. Loads a bundle produced by backend/ml/train_url_model.py.

The app works without a model (rules only); /api/health and every result say whether a model was used.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..config import settings
from ..schemas import ModelInfo
from .url_features import FEATURE_NAMES, url_feature_vector

log = logging.getLogger("phishguard.ml")


@dataclass
class LoadedModel:
    estimator: Any
    feature_names: list[str]
    phishing_threshold: float
    safe_threshold: float
    name: str
    metadata: dict


@lru_cache(maxsize=1)
def load_model(path: str | None = None) -> LoadedModel | None:
    model_path = Path(path) if path else settings.model_path
    if not model_path.exists():
        log.info("No URL model at %s; running rules-only.", model_path)
        return None
    try:
        import joblib

        bundle = joblib.load(model_path)
    except Exception as exc:  # pragma: no cover - depends on local artifact
        log.error("Could not load model %s: %s", model_path, exc)
        return None
    if not isinstance(bundle, dict) or "model" not in bundle or "feature_names" not in bundle:
        log.error("Model file %s is not a PhishGuard bundle (expected dict with 'model' and 'feature_names').", model_path)
        return None
    unknown = [f for f in bundle["feature_names"] if f not in FEATURE_NAMES]
    if unknown:
        log.error("Model expects features this app cannot compute: %s. Retrain with backend/ml/train_url_model.py.", unknown)
        return None
    return LoadedModel(
        estimator=bundle["model"],
        feature_names=list(bundle["feature_names"]),
        phishing_threshold=float(bundle.get("phishing_threshold", 0.8)),
        safe_threshold=float(bundle.get("safe_threshold", 0.2)),
        name=str(bundle.get("name", model_path.name)),
        metadata=dict(bundle.get("metadata", {})),
    )


def predict_url(url: str) -> ModelInfo:
    model = load_model()
    if model is None:
        return ModelInfo(used=False, note="No trained URL model is installed; verdict is based on rule-based evidence only.")
    feats = url_feature_vector(url)
    row = [[feats[name] for name in model.feature_names]]
    try:
        prob = float(model.estimator.predict_proba(row)[0][1])
    except Exception as exc:  # pragma: no cover
        log.error("Model inference failed: %s", exc)
        return ModelInfo(used=False, name=model.name, note="Model inference failed; rules only.")
    if prob >= model.phishing_threshold:
        decision = "phishing"
    elif prob <= model.safe_threshold:
        decision = "safe"
    else:
        decision = "abstain"
    trained_on = model.metadata.get("dataset", "unspecified data")
    return ModelInfo(
        used=True, name=model.name, probability=round(prob, 4), decision=decision,
        note=f"URL-only classifier trained on {trained_on}; thresholds {model.safe_threshold}/{model.phishing_threshold}. "
             "It does not see message text, sender or page content.",
    )
