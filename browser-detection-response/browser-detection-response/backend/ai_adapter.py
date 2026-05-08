"""AI adapter shim for scoring telemetry events.

Lightweight placeholder that uses a small JSON model when available,
and falls back to a heuristic scorer. Returns a dict with keys:
`risk_score` (0-100), `risk_level`, `reasons`, and `confidence`.
"""
from typing import Dict, Any
import os
import json


def _heuristic_score(event: Dict[str, Any]) -> float:
    base = float(event.get("risk_score", 0) or 0)
    boost = 0.0
    for f in ("feature_login_keywords", "credential_submission", "is_executable_download"):
        if event.get(f):
            boost += 10.0
    if event.get("feature_suspicious_tld"):
        boost += 5.0
    if event.get("feature_shortener_used"):
        boost += 3.0
    return min(100.0, base + boost)


def _model_score(event: Dict[str, Any], model: Dict[str, Any]) -> float:
    try:
        bias = float(model.get("bias", 0.0))
        base_weight = float(model.get("base_weight", 0.0))
        features_weights = model.get("features", {}) or {}

        score = bias + base_weight * float(event.get("risk_score", 0) or 0)
        for fname, w in features_weights.items():
            try:
                val = float(event.get(fname, 0) or 0)
            except Exception:
                val = 0.0
            score += float(w) * val

        return max(0.0, min(100.0, score))
    except Exception:
        return _heuristic_score(event)


def _load_model() -> Dict[str, Any] | None:
    path = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "models", "ai_model.json"))
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
    except Exception:
        return None
    return None


def score_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Score an event and return scoring metadata.

    Returns: {"risk_score": float, "risk_level": str, "reasons": [str], "confidence": float}
    """
    model = _load_model()
    if model:
        score = _model_score(event, model)
    else:
        score = _heuristic_score(event)

    if score >= 75:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "INFO"

    reasons = []
    if event.get("credential_submission"):
        reasons.append("Detected credential submission patterns")
    if event.get("feature_login_keywords"):
        reasons.append("Login-related keywords present")
    if event.get("is_executable_download"):
        reasons.append("Executable download observed")

    if model:
        confidence = min(100.0, 60.0 + (score * 0.4))
    else:
        confidence = min(100.0, 40.0 + (score * 0.4))

    return {"risk_score": float(score), "risk_level": level, "reasons": reasons, "confidence": float(confidence)}
