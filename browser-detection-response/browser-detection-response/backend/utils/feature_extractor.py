from urllib.parse import urlparse
import re

# -------------------------
# DOMAIN EXTRACTOR
# -------------------------
def extract_domain(url):
    try:
        return urlparse(url).hostname or "unknown"
    except:
        return "unknown"

# -------------------------
# IP CHECK
# -------------------------
def is_ip(domain):
    return re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain) is not None

# -------------------------
# FEATURE EXTRACTION (IMPROVED)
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

        # IMPORTANT FLAGS
        "feature_ip_url": 1 if is_ip(domain) else 0,
        "feature_http": 1 if url.startswith("http://") else 0,
        "feature_invalid_ssl": 0,

        # REQUIRED FIELDS
        "is_executable_download": 0,
        "credential_submission": 0
    }

    # --------- LOGIN/PASSWORD KEYWORDS ---------
    # Only flag if it's an actual login/signin page, not just containing the word
    login_paths = ["/login", "/signin", "/sign-in", "/account", "/accounts/login", "/user/login", "/auth/login"]
    if any(path in url_lower for path in login_paths):
        features["feature_login_keywords"] = 1

    # --------- SUSPICIOUS TLDS ---------
    # Only flag clearly suspicious TLDs
    suspicious_tlds = [".xyz", ".top", ".tk", ".ru", ".ml", ".ga", ".cf"]
    if any(domain.endswith(tld) for tld in suspicious_tlds):
        features["feature_suspicious_tld"] = 1

    # --------- URL SHORTENERS ---------
    shorteners = ["bit.ly", "tinyurl", "t.co", "ow.ly", "goo.gl", "short.link"]
    if any(shortener in domain for shortener in shorteners):
        features["feature_shortener_used"] = 1

    # --------- EXECUTABLE DOWNLOADS ---------
    # Only flag actual executable files
    executable_extensions = [".exe", ".dll", ".msi", ".scr", ".bat"]
    if any(ext in url_lower for ext in executable_extensions):
        features["is_executable_download"] = 1

    # --------- PHISHING INDICATORS ---------
    # Only flag if there's a combination of suspicious factors
    phishing_patterns = ["/verify", "/confirm", "/update-info", "/urgent", "/limited-time"]
    if any(pattern in url_lower for pattern in phishing_patterns):
        features["credential_submission"] = 1

    # --------- SUSPICIOUS URL PATTERNS ---------
    # Multiple subdomains (only flag if REALLY many subdomain levels)
    subdomain_count = domain.count('.') if domain != "unknown" else 0
    if subdomain_count > 4:  # Changed from > 3 to > 4 (e.g., sub.sub.sub.sub.example.com)
        features["feature_domain_switch"] = 1

    # Long URL (very long URLs can hide real domain)
    if len(url) > 200:  # Changed from 150 to 200 (search URLs are often >150)
        features["feature_redirect_count"] = 1

    # IP address directly in URL
    if is_ip(domain):
        features["feature_ip_url"] = 1

    return features