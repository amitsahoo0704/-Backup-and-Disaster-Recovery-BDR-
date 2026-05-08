import os
import json
import numpy as np
from sklearn.ensemble import IsolationForest

BEHAVIOR_LOG_PATH = os.path.join(os.path.dirname(__file__), "behavior_log.json")

model = None
last_trained_size = 0
RETRAIN_THRESHOLD = 20  # retrain after 20 new logs


# =====================================================
# LOAD LOG DATA
# =====================================================
def load_logs():

    if not os.path.exists(BEHAVIOR_LOG_PATH):
        return []

    with open(BEHAVIOR_LOG_PATH, "r") as f:
        try:
            return json.load(f)
        except:
            return []


# =====================================================
# TRAIN MODEL
# =====================================================
def train_model(logs):

    global model, last_trained_size

    if len(logs) < 15:
        return None  # not enough data

    feature_vectors = []

    for entry in logs:
        features = entry.get("features", {})
        vector = [
            features.get("feature_redirect_count", 0),
            features.get("feature_domain_switch", 0),
            features.get("feature_shortener_used", 0),
            features.get("feature_suspicious_tld", 0),
            features.get("feature_login_keywords", 0),
            features.get("feature_script_count", 0)
        ]
        feature_vectors.append(vector)

    X = np.array(feature_vectors)

    model = IsolationForest(
        contamination=0.1,
        random_state=42,
        n_estimators=100
    )

    model.fit(X)
    last_trained_size = len(logs)

    print(f"[Anomaly Model] Trained on {len(logs)} samples")

    return model


# =====================================================
# ENSURE MODEL IS FRESH
# =====================================================
def ensure_model_updated():

    global model, last_trained_size

    logs = load_logs()

    if model is None:
        return train_model(logs)

    # Retrain only if dataset grew enough
    if len(logs) - last_trained_size >= RETRAIN_THRESHOLD:
        return train_model(logs)

    return model


# =====================================================
# DETECT ANOMALY
# =====================================================
def detect_anomaly(features):

    model_instance = ensure_model_updated()

    if model_instance is None:
        return 0  # Not enough data yet

    vector = np.array([[
        features.get("feature_redirect_count", 0),
        features.get("feature_domain_switch", 0),
        features.get("feature_shortener_used", 0),
        features.get("feature_suspicious_tld", 0),
        features.get("feature_login_keywords", 0),
        features.get("feature_script_count", 0)
    ]])

    prediction = model_instance.predict(vector)

    if prediction[0] == -1:
        return 20  # anomaly penalty
    else:
        return 0