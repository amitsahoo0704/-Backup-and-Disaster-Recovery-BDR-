from urllib.parse import urlparse
import re
import ssl
import socket

# -------------------------
# HELPERS
# -------------------------

def extract_domain(url):
    try:
        return urlparse(url).hostname or ""
    except:
        return ""

def is_ip(domain):
    return re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain) is not None


# -------------------------
# SSL CHECK
# -------------------------

def check_ssl_certificate(domain):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                return True
    except:
        return False


# -------------------------
# FEATURE ENGINE
# -------------------------

def extract_features(url):
    domain = extract_domain(url)
    url_lower = url.lower()

    features = {
        "feature_redirect_count": 0,
        "feature_domain_switch": 0,
        "feature_shortener_used": 0,
        "feature_suspicious_tld": 0,
        "feature_login_keywords": 0,
        "feature_script_count": 0,

        # NEW FEATURES
        "feature_ip_url": 1 if is_ip(domain) else 0,
        "feature_http": 1 if url.startswith("http://") else 0,
        "feature_invalid_ssl": 0,

        # EXPLOITER DETECTION FEATURES
        "feature_log4shell_pattern": 0,
        "feature_exploit_port_scan": 0,
        "feature_suspicious_query_params": 0,
        "feature_exploit_path_traversal": 0,
        "feature_exploit_payload_encoding": 0
    }

    if any(k in url_lower for k in ["login", "signin", "password"]):
        features["feature_login_keywords"] = 1

    if domain.endswith((".xyz", ".top", ".tk", ".ru")):
        features["feature_suspicious_tld"] = 1

    if any(s in domain for s in ["bit.ly", "tinyurl", "t.co"]):
        features["feature_shortener_used"] = 1

    if url.startswith("https://") and domain:
        if not check_ssl_certificate(domain):
            features["feature_invalid_ssl"] = 1

    # ==========================================
    # EXPLOITER DETECTION PATTERNS
    # ==========================================

    # Log4Shell JNDI patterns (${jndi:, ${lower:, ${upper:, ldap://, rmi://, dns://)
    if any(p in url_lower for p in ["${jndi:", "${lower:", "${upper:", "ldap://", "rmi://", "dns://", "jndi:"]):
        features["feature_log4shell_pattern"] = 1

    # Suspicious ports commonly targeted by exploiters
    suspicious_ports = [":135", ":139", ":445", ":1433", ":3306", ":3389", ":5985", ":5986", ":8088", ":8080", ":9000", ":22", ":161"]
    if any(port in url for port in suspicious_ports):
        features["feature_exploit_port_scan"] = 1

    # Suspicious query parameters used in exploits
    exploit_params = ["cmd=", "exec=", "shell=", "password=", "passwd=", "xp_cmdshell", "${", "eval(", "system(", "exec("]
    if any(p in url_lower for p in exploit_params):
        features["feature_suspicious_query_params"] = 1

    # Path traversal patterns (directory traversal attacks)
    if any(p in url_lower for p in ["../", "..\\", "%2e%2e", "%252e", "....//", "..%2f", "..%5c"]):
        features["feature_exploit_path_traversal"] = 1

    # Suspicious encoding patterns often used in exploit payloads
    if any(p in url_lower for p in ["%25", "%00", "%0a", "%0d", "\\x", "\\u00", "base64:", "powershell", "cmd.exe", "/bin/sh"]):
        features["feature_exploit_payload_encoding"] = 1

    return features


# -------------------------
# RISK ENGINE
# -------------------------

def calculate_risk(url):
    features = extract_features(url)

    # ✅ USE SAME NAMES AS TELEMETRY
    risk_base_score = 0
    risk_anomaly_penalty = 0

    # -------------------------
    # SCORING
    # -------------------------

    # HTTP (non-secure)
    if features.get("feature_http", 0):
        risk_base_score += 20

    # IP-based URL
    if features.get("feature_ip_url", 0):
        risk_base_score += 40

    # Invalid SSL
    if features.get("feature_invalid_ssl", 0):
        risk_base_score += 40

    # Combined anomaly (VERY IMPORTANT)
    if features.get("feature_ip_url", 0) and features.get("feature_invalid_ssl", 0):
        risk_anomaly_penalty += 20

    # Phishing keywords
    if features.get("feature_login_keywords", 0):
        risk_base_score += 25

    # Suspicious TLD
    if features.get("feature_suspicious_tld", 0):
        risk_base_score += 20

    # Shortener
    if features.get("feature_shortener_used", 0):
        risk_base_score += 10

    # -------------------------
    # FINAL SCORE
    # -------------------------

    risk_final_score = min(risk_base_score + risk_anomaly_penalty, 100)

    # -------------------------
    # RISK LEVEL + ACTION
    # -------------------------

    if risk_final_score >= 71:
        risk_level = "HIGH"
        action_taken = "BLOCK"
    elif risk_final_score >= 31:
        risk_level = "MEDIUM"
        action_taken = "WARN"
    else:
        risk_level = "LOW"
        action_taken = "ALLOW"

    return (
        features,
        risk_base_score,
        risk_anomaly_penalty,
        risk_final_score,
        risk_level,
        action_taken
    )