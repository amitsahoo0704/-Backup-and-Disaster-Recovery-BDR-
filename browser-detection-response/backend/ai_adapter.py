"""Pluggable AI scoring adapter (placeholder implementation).

Provides `score_event(event)` returning dict: {risk_score, risk_level, reasons, confidence}
"""
from typing import Dict


def score_event(event: Dict) -> Dict:
    """Simple rule-based scorer used as a placeholder for an ML model.

    Returns higher scores for credential submission and executable downloads.
    """
    base = event.get("risk_score", 0) or 0
    features = {
        "credential_submission": int(bool(event.get("credential_submission") or event.get("telemetry", {}).get("credential_submission"))),
        "is_executable_download": int(bool(event.get("is_executable_download") or event.get("telemetry", {}).get("is_executable_download")))
    }

    score = float(base)
    reasons = []
    if features["credential_submission"]:
        score = max(score, 60)
        reasons.append("Credential submission detected - potential phishing")
    if features["is_executable_download"]:
        score = max(score, 75)
        reasons.append("Executable download detected")

    # small boost for suspicious TLD
    if event.get("feature_suspicious_tld"):
        score += 5
        reasons.append("Suspicious TLD")

    confidence = 0.5 + min(0.5, score / 200.0)
    level = "LOW"
    if score >= 80:
        level = "HIGH"
    elif score >= 50:
        level = "MEDIUM"

    return {
        "risk_score": int(score),
        "risk_level": level,
        "reasons": reasons,
        "confidence": round(confidence, 2)
    }
