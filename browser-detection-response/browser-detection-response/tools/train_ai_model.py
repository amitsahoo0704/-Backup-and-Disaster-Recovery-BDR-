"""Generate a simple linear AI model JSON for `ai_adapter`.

This creates `../models/ai_model.json` relative to the backend folder.
Run from workspace root as:

    python tools/train_ai_model.py

The generated model is intentionally simple — replace with a
trained model and weights in production.
"""
import os
import json

ROOT = os.path.dirname(os.path.dirname(__file__))
MODELS_DIR = os.path.join(ROOT, "models")
MODEL_PATH = os.path.join(MODELS_DIR, "ai_model.json")

os.makedirs(MODELS_DIR, exist_ok=True)

# Simple linear model: score = bias + base_weight * backend_score + sum(weights * features)
model = {
    "bias": 0.0,
    "base_weight": 0.6,
    "features": {
        "feature_login_keywords": 8.0,
        "credential_submission": 12.0,
        "is_executable_download": 15.0,
        "feature_suspicious_tld": 5.0,
        "feature_shortener_used": 3.0,
        "feature_script_count": 0.5
    }
}

with open(MODEL_PATH, "w", encoding="utf-8") as fh:
    json.dump(model, fh, indent=2)

print(f"Wrote model to {MODEL_PATH}")
