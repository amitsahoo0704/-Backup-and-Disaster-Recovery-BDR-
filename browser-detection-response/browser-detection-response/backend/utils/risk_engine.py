def calculate_risk(url, features):

    risk_base_score = 0
    risk_anomaly_penalty = 0

    # -------------------------
    # SCORING
    # -------------------------

    if features.get("feature_http", 0):
        risk_base_score += 15  # HTTP without HTTPS

    if features.get("feature_ip_url", 0):
        risk_base_score += 50  # IP URLs are genuinely suspicious

    if features.get("feature_ip_url", 0) and features.get("feature_login_keywords", 0):
        risk_anomaly_penalty += 15  # IP + login is very suspicious

    if features.get("feature_login_keywords", 0):
        risk_base_score += 20  # Actual login pages need context

    if features.get("feature_suspicious_tld", 0):
        risk_base_score += 25  # Suspicious TLDs are usually bad

    if features.get("feature_shortener_used", 0):
        risk_base_score += 15  # Shortened URLs should be checked

    if features.get("is_executable_download", 0):
        risk_base_score += 50  # Executables are very dangerous

    if features.get("credential_submission", 0):
        risk_base_score += 35  # Credential submission requests are concerning

    # -------------------------
    # FINAL SCORE
    # -------------------------
    risk_final_score = min(risk_base_score + risk_anomaly_penalty, 100)

    # -------------------------
    # RISK LEVEL (Adjusted thresholds)
    # -------------------------
    if risk_final_score >= 75:  # Need strong evidence for HIGH
        risk_level = "HIGH"
        action_taken = "BLOCK"
    elif risk_final_score >= 40:  # Need moderate evidence for MEDIUM
        risk_level = "MEDIUM"
        action_taken = "WARN"
    else:
        risk_level = "LOW"
        action_taken = "ALLOW"

    return (
        risk_base_score,
        risk_anomaly_penalty,
        risk_final_score,
        risk_level,
        action_taken
    )