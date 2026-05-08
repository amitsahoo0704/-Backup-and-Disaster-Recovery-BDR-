# pyright: reportMissingImports=false, reportMissingModuleSource=false
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
import uuid
import json
import os
import sys
import socket
import psutil
import platform
import hashlib
from getpass import getuser
from urllib.parse import urlparse

BACKEND_DIR = os.path.dirname(__file__) 
REPO_ROOT = os.path.dirname(BACKEND_DIR)
LOCAL_SITE_PACKAGES = os.path.join(REPO_ROOT, "venv", "Lib", "site-packages")

if os.path.isdir(LOCAL_SITE_PACKAGES) and LOCAL_SITE_PACKAGES not in sys.path:
    sys.path.insert(0, LOCAL_SITE_PACKAGES)
# Ensure backend folder is importable when running `python app.py` directly
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from flask import Flask, request, jsonify, make_response
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
import requests
from typing import Dict
import time
try:
    from utils.audit_uploader import upload_audit_file
except Exception:
    # best-effort import; endpoint will return error if functionality missing
    upload_audit_file = None

try:
    from utils.feature_extractor import extract_features, extract_domain
    from utils.risk_engine import calculate_risk
    from validator import validate_event
    from ai_adapter import score_event
    from utils.dlp import check_dlp
except Exception:
    # If running as a package (or different import context), try relative imports
    from .utils.feature_extractor import extract_features, extract_domain
    from .utils.risk_engine import calculate_risk
    from .validator import validate_event
    from .ai_adapter import score_event
    from .utils.dlp import check_dlp

try:
    import jwt
    from jwt import InvalidTokenError, ExpiredSignatureError
except Exception:
    jwt = None
    InvalidTokenError = Exception
    ExpiredSignatureError = Exception

app = Flask(__name__)
CORS(
    app,
    resources={r"/*": {"origins": "*"}},
    supports_credentials=False,
    methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

LOG_FILE = os.path.join(os.path.dirname(__file__), "telemetry_log.json")

# Runtime configuration (can be set via environment variables)
BDR_MODE = os.environ.get("BDR_MODE", "monitor").lower()  # monitor | enforce
SIEM_ENABLED = os.environ.get("SIEM_ENABLED", "true").lower() in ("1", "true", "yes")
SIEM_URL = os.environ.get("SIEM_URL", "")  # e.g. https://splunk.example.com:8088/services/collector/event
SIEM_AUTH_TOKEN = os.environ.get("SIEM_AUTH_TOKEN", "")
SIEM_TIMEOUT = float(os.environ.get("SIEM_TIMEOUT", "5.0"))
# SOAR (playbook) forwarding configuration
SOAR_ENABLED = os.environ.get("SOAR_ENABLED", "false").lower() in ("1", "true", "yes")
SOAR_URL = os.environ.get("SOAR_URL", "")
SOAR_AUTH_TOKEN = os.environ.get("SOAR_AUTH_TOKEN", "")
SOAR_TRIGGER_SCORE = float(os.environ.get("SOAR_TRIGGER_SCORE", "0.9"))
SOAR_TIMEOUT = float(os.environ.get("SOAR_TIMEOUT", "5.0"))

# Admin API key for protected endpoints
ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY", "")
ADMIN_JWT_SECRET = os.environ.get("ADMIN_JWT_SECRET", ADMIN_API_KEY) or ""
ADMIN_JWT_ALGO = os.environ.get("ADMIN_JWT_ALGO", "HS256")

# Admin rate limit settings (simple in-memory limiter)
ADMIN_RATE_LIMIT_WINDOW = int(os.environ.get("ADMIN_RATE_LIMIT_WINDOW", "60"))  # seconds
ADMIN_RATE_LIMIT_MAX = int(os.environ.get("ADMIN_RATE_LIMIT_MAX", "30"))
_ADMIN_RATE = {}
REDIS_URL = os.environ.get("REDIS_URL", "")
_redis_client = None
try:
    if REDIS_URL:
        import redis as _redis
        _redis_client = _redis.from_url(REDIS_URL, decode_responses=True)
except Exception:
    _redis_client = None

# Audit log for admin actions (append-only JSONL)
AUDIT_LOG_FILE = os.path.join(BACKEND_DIR, "admin_audit.jsonl")

# Key management and token revocation files
ADMIN_KEYS_FILE = os.path.join(BACKEND_DIR, "admin_keys.json")
ADMIN_REVOKE_FILE = os.path.join(BACKEND_DIR, "admin_revoked_tokens.json")

# Telemetry retention (days)
TELEMETRY_RETENTION_DAYS = int(os.environ.get("TELEMETRY_RETENTION_DAYS", "90"))
# Key retirement settings
ADMIN_KEY_RETIREMENT_DAYS = int(os.environ.get("ADMIN_KEY_RETIREMENT_DAYS", "7"))
ADMIN_KEY_CLEANUP_INTERVAL_SECONDS = int(os.environ.get("ADMIN_KEY_CLEANUP_INTERVAL_SECONDS", "3600"))


# Load sanctioned extensions for monitoring/blocking decisions
SANCTIONED_EXTENSIONS = {"allowlist": [], "denylist": []}
try:
    SAN_EXT_FILE = os.path.join(BACKEND_DIR, "sanctioned_extensions.json")
    if os.path.exists(SAN_EXT_FILE):
        with open(SAN_EXT_FILE, "r", encoding="utf-8") as f:
            SANCTIONED_EXTENSIONS.update(json.load(f))
except Exception:
    SANCTIONED_EXTENSIONS = {"allowlist": [], "denylist": []}


def _decide_extension(extension_id: str, publisher: str = "", sanctioned: dict = None) -> Dict[str, str]:
    """Decide action for an extension based on allowlist/denylist.

    Returns a dict: {allowed: bool, action: 'ALLOW'|'WARN'|'BLOCK', reason: str}
    """
    eid = (extension_id or "").lower()
    pub = (publisher or "").lower()

    if sanctioned is None:
        sanctioned = SANCTIONED_EXTENSIONS

    # Deny if extension id or publisher matches denylist
    for d in sanctioned.get("denylist", []):
        if not d:
            continue
        if eid.endswith(d.lower()) or pub.endswith(d.lower()):
            return {"allowed": False, "action": "BLOCK", "reason": f"denylist match: {d}"}

    # Allow if in allowlist
    for a in sanctioned.get("allowlist", []):
        if not a:
            continue
        if eid.endswith(a.lower()) or pub.endswith(a.lower()):
            return {"allowed": True, "action": "ALLOW", "reason": f"allowlist match: {a}"}

    # Otherwise be cautious
    return {"allowed": False, "action": "WARN", "reason": "unknown extension - review recommended"}


def safe_print(*args, **kwargs):
    """Best-effort logging that won't break request handling on Windows consoles."""
    try:
        print(*args, **kwargs)
    except OSError:
        pass
    except UnicodeEncodeError:
        pass


def get_request_data():
    """Parse JSON payloads even when clients send raw text bodies."""
    if request.is_json:
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            return data

    raw_body = request.get_data(as_text=True) or ""
    if raw_body:
        try:
            parsed = json.loads(raw_body)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    return None


def normalize_event_url(data):
    """Build a usable URL-like target for browser and backend-originated events."""
    url = data.get("url", "")
    if url:
        return url

    host = (
        data.get("host")
        or data.get("target_host")
        or data.get("target_ip")
        or data.get("source_ip")
        or data.get("domain")
        or ""
    )
    port = data.get("port")

    if host and port:
        return f"http://{host}:{port}/"
    if host:
        return f"http://{host}/"
    return ""


def build_common_metadata(data, event_id=None, correlation_id=None):
    """Build a normalized telemetry envelope shared by all event types."""
    url = normalize_event_url(data)
    parsed = urlparse(url) if url else None
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": datetime.now(ZoneInfo("Asia/Kolkata")).isoformat(),
        "event_type": data.get("event_type", "UNKNOWN"),
        "url": url,
        "domain": extract_domain(url),
        "port": data.get("port", parsed.port if parsed else None),
        "device_name": data.get("device_name", get_device_id()),
        "user_name": data.get("user_name", get_system_user()),
        "browser_name": data.get("browser_name", "Chrome"),
        "extension_version": data.get("extension_version", "unknown"),
        "correlation_id": correlation_id or str(uuid.uuid4()),
        "incident_id": data.get("incident_id", ""),
        "source": data.get("source", "BDR"),
        "agent_type": data.get("agent_type", "browser_extension"),
        "validation_status": "accepted"
    }

# -------------------------
# SYSTEM INFO GETTERS
# -------------------------
def get_system_user():
    """Get the current system username"""
    try:
        return getuser()
    except:
        return "unknown_user"

def get_device_id():
    """Get consistent device ID based on hostname and first MAC address"""
    try:
        hostname = socket.gethostname()
        
        # Get actual MAC address for consistent device identification
        try:
            mac_address = uuid.uuid1().node  # Get MAC address from UUID1
            mac_hex = hex(mac_address)[2:].upper().zfill(12)
            return f"{hostname}-{mac_hex[:8]}"
        except:
            # Fallback: Use platform info + hostname hash
            platform_info = platform.platform()
            combined = f"{hostname}_{platform_info}"
            device_hash = hashlib.md5(combined.encode()).hexdigest()[:8].upper()
            return f"{hostname}-{device_hash}"
    except:
        return "unknown_device"

def get_source_ip():
    """Get the actual machine network IP (not localhost)"""
    try:
        # Get the actual network IP of the machine
        hostname = socket.gethostname()
        machine_ip = socket.gethostbyname(hostname)
        # Verify it's not localhost
        if machine_ip != '127.0.0.1':
            return machine_ip
    except:
        pass
    
    # Fallback: Try to get actual network interface IP
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return '127.0.0.1'

def get_chrome_process_info():
    """Get Chrome process information"""
    try:
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                if 'chrome' in proc.info['name'].lower():
                    return proc.info['name'], proc.info['pid']
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return "chrome.exe", 0  # Default if not found
    except:
        return "chrome.exe", 0

def generate_risk_reasons(features, risk_level, risk_score):
    """Generate human-readable reasons for the risk level"""
    reasons = []
    
    if features.get("feature_http", 0):
        reasons.append("Non-HTTPS (HTTP) connection - Not encrypted")
    
    if features.get("feature_ip_url", 0):
        reasons.append("IP address used instead of domain name - Phishing indicator")
    
    if features.get("feature_suspicious_tld", 0):
        reasons.append("Suspicious top-level domain detected (.xyz, .top, .tk, .ru)")
    
    if features.get("feature_login_keywords", 0):
        reasons.append("Login/password keywords detected in URL")
    
    if features.get("feature_shortener_used", 0):
        reasons.append("URL shortener detected - Hidden destination")
    
    if features.get("feature_invalid_ssl", 0):
        reasons.append("Invalid or missing SSL certificate")
    
    if features.get("credential_submission", 0):
        reasons.append("Password field detected on page")
    
    if features.get("is_executable_download", 0):
        reasons.append("Executable file download detected")
    
    if features.get("feature_ip_url", 0) and features.get("feature_login_keywords", 0):
        reasons.append("IP + login fields combination - High phishing risk")
    
    # If no specific reasons but still has risk, add generic reason
    if not reasons and risk_score > 0:
        if risk_level == "HIGH":
            reasons.append("Multiple suspicious indicators detected")
        elif risk_level == "MEDIUM":
            reasons.append("Suspicious characteristics detected")
    
    return reasons


def apply_backend_detection_overrides(event_type, risk_score, risk_level, action_taken, reasons):
    """Apply backend detections for known hostile activity patterns."""
    infection_monkey_detections = {
        "network_scan": "Infection Monkey detected: SMB scanning activity",
        "smb_scan": "Infection Monkey detected: SMB scanning activity",
        "brute_force": "Infection Monkey detected: brute force attempt",
        "lateral_movement": "Infection Monkey detected: lateral movement attempt",
    }

    if event_type in infection_monkey_detections:
        risk_score = 80
        risk_level = "HIGH"
        action_taken = "BLOCK"
        if infection_monkey_detections[event_type] not in reasons:
            reasons.append(infection_monkey_detections[event_type])

    # ==========================================
    # ATTACK EXPLOITER DETECTION RULES
    # ==========================================
    exploiter_detections = {
        # Hadoop/YARN Exploiter - Targets Hadoop YARN Resource Manager
        "hadoop_exploit": {
            "description": "Hadoop/YARN Exploiter detected: Attempt to exploit YARN Resource Manager",
            "indicators": [
                "YARN ResourceManager exploitation attempt",
                "Hadoop cluster unauthorized access",
                "YARN application submission exploit"
            ]
        },
        # Log4Shell Exploiter - CVE-2021-44228
        "log4shell_exploit": {
            "description": "Log4Shell Exploiter detected: JNDI injection attack via Log4j",
            "indicators": [
                "Log4j JNDI injection attempt (CVE-2021-44228)",
                "ldap:// or rmi:// payload in request",
                "JNDI lookup exploitation"
            ]
        },
        # MSSQL Exploiter - SQL Server attacks
        "mssql_exploit": {
            "description": "MSSQL Exploiter detected: SQL Server exploitation attempt",
            "indicators": [
                "MSSQL brute force or credential stuffing",
                "SQL injection against MSSQL backend",
                "xp_cmdshell execution attempt"
            ]
        },
        # PowerShell Exploiter - PowerShell-based attacks
        "powershell_exploit": {
            "description": "PowerShell Exploiter detected: PowerShell-based attack",
            "indicators": [
                "PowerShell Empire or Covenant framework",
                "Encoded PowerShell command execution",
                "PowerShell reverse shell attempt"
            ]
        },
        # RDP Exploiter - Remote Desktop Protocol attacks
        "rdp_exploit": {
            "description": "RDP Exploiter detected: Remote Desktop Protocol exploitation",
            "indicators": [
                "RDP brute force or credential stuffing",
                "BlueKeep (CVE-2019-0708) exploitation",
                "RDP session hijacking attempt"
            ]
        },
        # SMB Exploiter - Server Message Block attacks
        "smb_exploit": {
            "description": "SMB Exploiter detected: Server Message Block exploitation",
            "indicators": [
                "SMB brute force or credential stuffing",
                "EternalBlue (MS17-010) exploitation",
                "SMB relay attack detected"
            ]
        },
        # SNMP Exploiter - Simple Network Management Protocol attacks
        "snmp_exploit": {
            "description": "SNMP Exploiter detected: SNMP exploitation attempt",
            "indicators": [
                "SNMP community string brute force",
                "SNMP enumeration and reconnaissance",
                "SNMPv1/v2c weak community exploitation"
            ]
        },
        # SSH Exploiter - Secure Shell attacks
        "ssh_exploit": {
            "description": "SSH Exploiter detected: Secure Shell exploitation attempt",
            "indicators": [
                "SSH brute force or credential stuffing",
                "SSH key injection attempt",
                "SSH protocol downgrade attack"
            ]
        },
        # WMI Exploiter - Windows Management Instrumentation attacks
        "wmi_exploit": {
            "description": "WMI Exploiter detected: Windows Management Instrumentation exploitation",
            "indicators": [
                "WMI remote execution attempt",
                "WMI event subscription persistence",
                "WMI lateral movement technique"
            ]
        },
        # Zerologon Exploiter - CVE-2020-1472
        "zerologon_exploit": {
            "description": "Zerologon Exploiter detected: Netlogon privilege escalation (CVE-2020-1472)",
            "indicators": [
                "Netlogon authentication bypass attempt",
                "Active Directory domain controller compromise",
                "Zerologon credential reset attack"
            ]
        }
    }

    exploiter_aliases = {
        "hadoop_yarn_exploiter": "hadoop_exploit",
        "log4shell_exploiter": "log4shell_exploit",
        "mssql_exploiter": "mssql_exploit",
        "powershell_exploiter": "powershell_exploit",
        "rdp_exploiter": "rdp_exploit",
        "smb_exploiter": "smb_exploit",
        "snmp_exploiter": "snmp_exploit",
        "ssh_exploiter": "ssh_exploit",
        "wmi_exploiter": "wmi_exploit",
        "zerologon_exploiter": "zerologon_exploit",
    }

    normalized_event_type = exploiter_aliases.get(event_type, event_type)

    if normalized_event_type in exploiter_detections:
        risk_score = 95
        risk_level = "HIGH"
        action_taken = "BLOCK"
        detection_info = exploiter_detections[normalized_event_type]
        if detection_info["description"] not in reasons:
            reasons.append(detection_info["description"])
            for indicator in detection_info["indicators"]:
                if indicator not in reasons:
                    reasons.append(f"Indicator: {indicator}")

    return risk_score, risk_level, action_taken, reasons

# -------------------------
# WRITE LOG
# -------------------------
def write_log(event):
    # Delegate to telemetry writer which handles masking and JSONL writes.
    # Run server-side DLP checks and annotate the event prior to persisting
    try:
        # Ensure basic fields exist so telemetry consumers always see numeric risk and level
        try:
            if event.get("risk_score") is None:
                event["risk_score"] = 0
        except Exception:
            event["risk_score"] = 0
        if "risk_level" not in event or not event.get("risk_level"):
            event["risk_level"] = "UNKNOWN"
        if "action_taken" not in event:
            event["action_taken"] = "NONE"

        try:
            dlp_result = check_dlp(event)
        except Exception:
            dlp_result = {"match": False, "action": "ALLOW", "reasons": []}

        if dlp_result.get("match"):
            event["dlp_match"] = True
            event["dlp_action"] = dlp_result.get("action", "WARN")
            event["dlp_reasons"] = dlp_result.get("reasons", [])
            # Bump risk score for DLP-detected events
            try:
                base = float(event.get("risk_score", 0))
            except Exception:
                base = 0.0
            bump = 20.0 if event["dlp_action"] == "WARN" else 40.0
            event["risk_score"] = min(100.0, base + bump)
            # If enforcement mode and DLP recommends BLOCK, mark action
            if BDR_MODE == "enforce" and event["dlp_action"] == "BLOCK":
                event["action_taken"] = "BLOCK"
                event["action_status"] = "enforced"
    except Exception:
        # Best-effort DLP; do not fail logging on errors
        pass
    try:
        from telemetry.writer import write_event
    except Exception:
        safe_print("WRITE_LOG ERROR: telemetry.writer import failed")
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
            # If local write succeeded, optionally forward to SIEM
            try:
                if SIEM_ENABLED and SIEM_URL:
                    send_event_to_siem(event)
            except Exception:
                pass
            return True
        except Exception as e:
            safe_print("WRITE_LOG FALLBACK ERROR:", e)
            return False

    try:
        result = write_event(event, path=LOG_FILE)
        # Forward to SIEM when available (best-effort)
        try:
            if result and SIEM_ENABLED and SIEM_URL:
                send_event_to_siem(event)
        except Exception:
            pass
        # Forward to SOAR for high-confidence events
        try:
            if result and SOAR_ENABLED and SOAR_URL:
                try:
                    score = float(event.get("risk_score", 0))
                except Exception:
                    score = 0.0
                if score >= SOAR_TRIGGER_SCORE and event.get("log_category") in ("alert", "analysis"):
                    send_event_to_soar(event)
        except Exception:
            pass
        return result
    except Exception as e:
        safe_print("WRITE_LOG ERROR:", e)
        return False


def redact_event_for_siem(event: dict) -> dict:
    """Return a redacted copy of the event safe to forward to SIEM.

    - Remove sensitive fields and truncate large blobs.
    - Keep fields useful for detection and correlation.
    """
    redacted = {}
    allowed = (
        "event_id",
        "timestamp",
        "event_type",
        "url",
        "domain",
        "device_name",
        "user_name",
        "browser_name",
        "extension_version",
        "correlation_id",
        "risk_score",
        "risk_level",
        "reasons",
        "log_category",
        "page_title",
        "page_components",
        "event_type",
        "action_taken",
        "action_status",
    )

    for k in allowed:
        if k in event:
            redacted[k] = event[k]

    # extract domain safely
    if "url" in event and event.get("url"):
        try:
            parsed = urlparse(event.get("url"))
            redacted["app_domain"] = parsed.netloc
        except Exception:
            pass

    # Truncate raw payloads if present
    raw = event.get("raw_payload") or event.get("payload")
    if raw:
        try:
            s = str(raw)
            redacted["raw_payload"] = (s[:1024] + "...") if len(s) > 1024 else s
        except Exception:
            redacted["raw_payload"] = "<unavailable>"

    return redacted


def send_event_to_siem(event: dict) -> bool:
    """Forward a redacted event to the configured SIEM endpoint (if enabled).

    Returns True on success, False otherwise.
    """
    if not SIEM_ENABLED or not SIEM_URL:
        return False

    payload = {
        "index": os.environ.get("SIEM_INDEX", "bdr_telemetry"),
        "sourcetype": os.environ.get("SIEM_SOURCETYPE", "bdr:telemetry"),
        "event": redact_event_for_siem(event),
    }

    headers = {"Content-Type": "application/json"}
    if SIEM_AUTH_TOKEN:
        headers["Authorization"] = f"Splunk {SIEM_AUTH_TOKEN}"

    try:
        resp = requests.post(SIEM_URL, json=payload, headers=headers, timeout=SIEM_TIMEOUT)
        if resp.status_code in (200, 201, 202):
            return True
        else:
            safe_print("SIEM_FORWARD_FAILED:", resp.status_code, resp.text)
            return False
    except Exception as e:
        safe_print("SIEM_FORWARD_ERROR:", e)
        return False


def send_event_to_soar(event: dict) -> bool:
    """Forward a redacted event to a SOAR webhook for automated playbooks.

    Returns True on success, False otherwise.
    """
    if not SOAR_ENABLED or not SOAR_URL:
        return False

    payload = redact_event_for_siem(event)

    headers = {"Content-Type": "application/json"}
    # Use Bearer token for SOAR if provided
    if SOAR_AUTH_TOKEN:
        headers["Authorization"] = f"Bearer {SOAR_AUTH_TOKEN}"

    try:
        resp = requests.post(SOAR_URL, json=payload, headers=headers, timeout=SOAR_TIMEOUT)
        if resp.status_code in (200, 201, 202):
            return True
        else:
            safe_print("SOAR_FORWARD_FAILED:", resp.status_code, resp.text)
            return False
    except Exception as e:
        safe_print("SOAR_FORWARD_ERROR:", e)
        return False


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    if isinstance(error, HTTPException):
        return jsonify({
            "status": "error",
            "message": error.description,
            "code": error.code
        }), error.code
    safe_print("UNHANDLED_ERROR:", repr(error))
    return jsonify({
        "status": "error",
        "message": str(error)
    }), 500


@app.errorhandler(404)
def handle_not_found(error):
    return jsonify({
        "status": "error",
        "message": "Endpoint not found",
        "path": request.path
    }), 404


@app.errorhandler(405)
def handle_method_not_allowed(error):
    return jsonify({
        "status": "error",
        "message": "Method not allowed",
        "path": request.path
    }), 405


@app.before_request
def handle_preflight():
    if request.method == "OPTIONS":
        return make_response(("", 204))


@app.route("/", defaults={"path": ""}, methods=["OPTIONS"])
@app.route("/<path:path>", methods=["OPTIONS"])
def options_handler(path):
    return make_response(("", 204))


@app.after_request
def add_response_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Private-Network"] = "true"
    response.headers["Access-Control-Max-Age"] = "600"
    response.headers["Vary"] = "Origin"
    # Security headers to mitigate clickjacking, XSS and content spoofing
    # Prevent embedding in frames (clickjacking)
    response.headers["X-Frame-Options"] = "DENY"
    # Modern replacement for X-Frame-Options and a stricter CSP for API server
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';"
    )
    # Strict-Transport-Security when TLS is in use or explicitly enforced via env
    if request.is_secure or os.environ.get("FORCE_HSTS", "false").lower() in ("1", "true", "yes"):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
    # Prevent MIME type sniffing
    response.headers["X-Content-Type-Options"] = "nosniff"
    # Referrer policy
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # Basic XSS protection (legacy header; harmless fallback)
    response.headers["X-XSS-Protection"] = "0"
    return response


def is_admin_authorized(req) -> bool:
    """Check whether the incoming request is authorized for admin actions.

    Supports legacy `X-ADMIN-KEY` header and `Authorization: Bearer <token>` where token equals `ADMIN_API_KEY`.
    Also applies a simple per-ip rate limit.
    """
    if not ADMIN_API_KEY:
        return False

    # Rate limit by remote addr (Redis-backed when configured)
    remote = req.remote_addr or "unknown"
    if not _rate_allow(remote):
        return False

    # Check legacy header
    key = req.headers.get("X-ADMIN-KEY", "")
    if key and key == ADMIN_API_KEY:
        return True

    # Check Authorization Bearer token (JWT or legacy token)
    auth = req.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1].strip()
        # Legacy: token equals ADMIN_API_KEY
        if token and token == ADMIN_API_KEY:
            return True

        # Try JWT decode if available. Prefer key identified by token 'kid', then
        # fall back to scanning available keys. This supports key rotation where
        # tokens carry the `kid` header.
        if token and jwt:
            keys = _load_admin_keys()
            # Attempt to read kid from token header and try that key first
            try:
                hdr = jwt.get_unverified_header(token)
                kid = hdr.get("kid")
            except Exception:
                kid = None

            tried_kids = set()

            if kid:
                tried_kids.add(kid)
                # find matching key
                for k in keys:
                    if k.get("kid") == kid:
                        # respect scheduled retirement: if retired time exists and is past, do not use
                        retired_ts = k.get("retired")
                        if retired_ts:
                            try:
                                rt = datetime.fromisoformat(retired_ts)
                                if datetime.now(ZoneInfo("Asia/Kolkata")) >= rt:
                                    # key is retired
                                    continue
                            except Exception:
                                # If retired field is present but unparsable, skip the key
                                continue
                        secret = k.get("secret")
                        if secret:
                            try:
                                decoded = jwt.decode(token, secret, algorithms=[ADMIN_JWT_ALGO], options={"verify_exp": False})
                                # Manual expiry check with small leeway (120s)
                                try:
                                    exp = int(decoded.get("exp", 0))
                                except Exception:
                                    exp = 0
                                now_ts = int(datetime.utcnow().timestamp())
                                if exp and exp + 120 < now_ts:
                                    return False
                                jti = decoded.get("jti")
                                if jti and _is_jti_revoked(jti):
                                    return False
                                if decoded.get("role") == "admin":
                                    return True
                            except InvalidTokenError:
                                pass

            # Fallback: try all keys not already tried
            for k in keys:
                if k.get("kid") in tried_kids:
                    continue
                # skip retired keys whose retired time has passed
                retired_ts = k.get("retired")
                if retired_ts:
                    try:
                        rt = datetime.fromisoformat(retired_ts)
                        if datetime.now(ZoneInfo("Asia/Kolkata")) >= rt:
                            continue
                    except Exception:
                        continue
                secret = k.get("secret")
                if not secret:
                    continue
                try:
                    decoded = jwt.decode(token, secret, algorithms=[ADMIN_JWT_ALGO], options={"verify_exp": False})
                    try:
                        exp = int(decoded.get("exp", 0))
                    except Exception:
                        exp = 0
                    now_ts = int(datetime.utcnow().timestamp())
                    if exp and exp + 120 < now_ts:
                        return False
                    jti = decoded.get("jti")
                    if jti and _is_jti_revoked(jti):
                        return False
                    if decoded.get("role") == "admin":
                        return True
                except InvalidTokenError:
                    continue

    return False


def audit_admin_action(actor: str, action: str, details: dict = None):
    """Append an audit line to the admin audit JSONL file."""
    try:
        entry = {
            "timestamp": datetime.now(ZoneInfo("Asia/Kolkata")).isoformat(),
            "actor": actor,
            "action": action,
            "details": details or {}
        }
        with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        safe_print("AUDIT_WRITE_ERROR")


def _cleanup_retired_keys(retention_days: int = None) -> dict:
    """Remove keys whose retired timestamp is older than retention_days.

    Returns a dict with counts: {removed: N, kept: M}
    """
    if retention_days is None:
        retention_days = ADMIN_KEY_RETIREMENT_DAYS
    try:
        keys = _load_admin_keys()
        now = datetime.now(ZoneInfo("Asia/Kolkata"))
        keep = []
        removed = []
        for k in keys:
            retired_ts = k.get("retired")
            if not retired_ts:
                keep.append(k)
                continue
            try:
                rt = datetime.fromisoformat(retired_ts)
            except Exception:
                # unparsable retire time: keep for safety
                keep.append(k)
                continue
            # if retired older than retention_days, remove
            if (now - rt).total_seconds() >= retention_days * 86400:
                removed.append(k)
            else:
                keep.append(k)

        if removed:
            # persist kept keys
            saved = _save_admin_keys(keep)
            # audit each removal
            for r in removed:
                audit_admin_action("system", "remove_retired_key", {"kid": r.get("kid"), "retired": r.get("retired")})
            return {"removed": len(removed), "kept": len(keep)}
        return {"removed": 0, "kept": len(keep)}
    except Exception as e:
        safe_print("CLEANUP_ERROR:", e)
        return {"removed": 0, "kept": 0}


def _start_cleanup_thread():
    import threading

    def loop():
        while True:
            try:
                _cleanup_retired_keys()
            except Exception:
                pass
            time.sleep(ADMIN_KEY_CLEANUP_INTERVAL_SECONDS)

    t = threading.Thread(target=loop, daemon=True)
    t.start()


# Register cleanup thread at app startup. Flask 3 uses `before_serving`; older
# versions had `before_first_request`. Use the most appropriate available hook.
def _ensure_cleanup_thread():
    try:
        _start_cleanup_thread()
    except Exception:
        pass

try:
    # Flask 3+: before_serving exists
    if hasattr(app, "before_serving"):
        app.before_serving(_ensure_cleanup_thread)
    elif hasattr(app, "before_first_request"):
        app.before_first_request(_ensure_cleanup_thread)
    else:
        # Last resort: register on before_request once
        app.before_request(_ensure_cleanup_thread)
except Exception:
    # If app doesn't support these hooks in test import time, ignore
    pass


def _load_admin_keys():
    """Return a list of key dicts: [{'kid':..., 'secret':...}, ...].

    If ADMIN_KEYS_FILE exists, load keys from it. Otherwise build a default
    key list from `ADMIN_JWT_SECRET` or `ADMIN_API_KEY` for backward compatibility.
    """
    try:
        if os.path.exists(ADMIN_KEYS_FILE):
            with open(ADMIN_KEYS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                keys = data.get("keys", [])
                # current may be indicated by 'current' field; ensure ordering
                current = data.get("current")
                if current:
                    keys = [current] + [k for k in keys if k.get("kid") != current.get("kid")]
                # Each key should be normalized to include metadata
                normalized = []
                for k in keys:
                    nk = dict(k)
                    # created/retired fields are optional
                    nk.setdefault("created", None)
                    nk.setdefault("retired", None)
                    nk.setdefault("kid", nk.get("kid") or "")
                    nk.setdefault("secret", nk.get("secret") or "")
                    normalized.append(nk)
                return normalized
    except Exception:
        pass

    # Fallback: use ADMIN_JWT_SECRET or ADMIN_API_KEY
    fallback = []
    if ADMIN_JWT_SECRET:
        fallback.append({"kid": "default", "secret": ADMIN_JWT_SECRET, "created": None, "retired": None})
    elif ADMIN_API_KEY:
        fallback.append({"kid": "default", "secret": ADMIN_API_KEY, "created": None, "retired": None})
    return fallback


def _save_admin_keys(keys, current=None):
    try:
        # normalize keys: ensure dicts and include created/retired
        nk = []
        for k in keys:
            d = dict(k)
            d.setdefault("created", d.get("created"))
            d.setdefault("retired", d.get("retired"))
            nk.append(d)
        payload = {"keys": nk}
        if current:
            payload["current"] = current
        with open(ADMIN_KEYS_FILE, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        return True
    except Exception as e:
        safe_print("ADMIN_KEYS_SAVE_ERROR:", e)
        return False


def _load_revoked_jtis():
    # Prefer Redis set if available
    try:
        if _redis_client:
            members = _redis_client.smembers("bdr:revoked_jtis") or []
            return set(members)
    except Exception:
        pass
    try:
        if os.path.exists(ADMIN_REVOKE_FILE):
            with open(ADMIN_REVOKE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    return set(data)
                return set()
    except Exception:
        pass
    return set()


def _save_revoked_jtis(jtis: set):
    # Prefer Redis if available
    try:
        if _redis_client:
            if not jtis:
                # clear set
                _redis_client.delete("bdr:revoked_jtis")
                return True
            _redis_client.sadd("bdr:revoked_jtis", *list(jtis))
            return True
    except Exception:
        pass
    try:
        with open(ADMIN_REVOKE_FILE, "w", encoding="utf-8") as f:
            json.dump(sorted(list(jtis)), f, indent=2)
        return True
    except Exception as e:
        safe_print("REVOKE_SAVE_ERROR:", e)
        return False


def _is_jti_revoked(jti: str) -> bool:
    if not jti:
        return False
    revoked = _load_revoked_jtis()
    return jti in revoked


def _revoke_jti(jti: str) -> bool:
    if not jti:
        return False
    try:
        if _redis_client:
            return _redis_client.sadd("bdr:revoked_jtis", jti) >= 1
    except Exception:
        pass
    revoked = _load_revoked_jtis()
    revoked.add(jti)
    return _save_revoked_jtis(revoked)


def _rate_allow(remote: str) -> bool:
    """Rate-limit by remote address. Uses Redis when configured, otherwise in-memory."""
    try:
        if _redis_client:
            key = f"bdr:rate:{remote}"
            count = _redis_client.incr(key)
            # set expiry on first increment
            if count == 1:
                _redis_client.expire(key, ADMIN_RATE_LIMIT_WINDOW)
            return int(count) <= ADMIN_RATE_LIMIT_MAX
    except Exception:
        pass

    # In-memory fallback
    now_ts = int(time.time())
    window = ADMIN_RATE_LIMIT_WINDOW
    bucket = _ADMIN_RATE.get(remote, [])
    bucket = [t for t in bucket if t > now_ts - window]
    if len(bucket) >= ADMIN_RATE_LIMIT_MAX:
        return False
    bucket.append(now_ts)
    _ADMIN_RATE[remote] = bucket
    return True


def process_analysis_event(data, log_category="analysis"):
    """Process a telemetry event through the shared risk-analysis pipeline."""
    event_type = data.get("event_type") or ("search" if data.get("search_query") else "url_visit")
    url = normalize_event_url(data)
    referrer = data.get("referrer", "")
    search_query = data.get("search_query", None)
    client_telemetry = data.get("telemetry", {}) or {}

    browser_event_types = {
        "url_visit",
        "search",
        "file_download",
        "suspicious_domain",
        "tamper",
        "file_execution",
    }
    if event_type in browser_event_types and not url:
        return jsonify({"error": "Missing required field: url"}), 400

    features = extract_features(url) if url else {
        "feature_redirect_count": 0,
        "feature_domain_switch": 0,
        "feature_shortener_used": 0,
        "feature_suspicious_tld": 0,
        "feature_login_keywords": 0,
        "feature_script_count": 0,
        "credential_submission": 0,
        "is_executable_download": 0,
    }

    if client_telemetry:
        if client_telemetry.get("feature_login_keywords"):
            features["feature_login_keywords"] = 1

        if client_telemetry.get("credential_submission"):
            features["credential_submission"] = 1

        if client_telemetry.get("is_executable_download"):
            features["is_executable_download"] = 1

        if client_telemetry.get("feature_script_count", 0) > features.get("feature_script_count", 0):
            features["feature_script_count"] = client_telemetry["feature_script_count"]

    base, anomaly, final, risk, action = calculate_risk(url, features)

    process_name, process_pid = get_chrome_process_info()
    reasons = generate_risk_reasons(features, risk, final)
    final, risk, action, reasons = apply_backend_detection_overrides(event_type, final, risk, action, reasons)

    event = build_common_metadata({**data, "url": url})
    event.update({
        "log_category": log_category,
        "event_type": event_type,
        "referrer": referrer,
        "search_query": search_query or "",
        "page_title": data.get("page_title", ""),
        "source_ip": data.get("source_ip", get_source_ip()),
        "target_host": data.get("target_host", data.get("host", "")),
        "target_ip": data.get("target_ip", ""),
        "risk_score": final,
        "risk_level": risk,
        "risk_base_score": base,
        "risk_anomaly_penalty": anomaly,
        "risk_final_score": final,
        "severity": risk,
        "reasons": reasons,
        "feature_redirect_count": features.get("feature_redirect_count", 0),
        "feature_domain_switch": features.get("feature_domain_switch", 0),
        "feature_shortener_used": features.get("feature_shortener_used", 0),
        "feature_suspicious_tld": features.get("feature_suspicious_tld", 0),
        "feature_login_keywords": features.get("feature_login_keywords", 0),
        "feature_script_count": features.get("feature_script_count", 0),
        "credential_submission": features.get("credential_submission", 0),
        "is_executable_download": features.get("is_executable_download", 0),
        "file_name": data.get("file_name", ""),
        "file_hash": data.get("file_hash", ""),
        "file_size": data.get("file_size", 0),
        "process_name": data.get("process_name", process_name),
        "process_pid": data.get("process_pid", process_pid),
        "process_child": data.get("process_child", ""),
        "action_taken": action,
        "action_status": data.get("action_status", "evaluated"),
        "edr_agent_status": data.get("edr_agent_status", "pending"),
        "edr_command_id": data.get("edr_command_id", ""),
        "edr_action_result": data.get("edr_action_result", "")
    })

    if event.get("port") == 5050:
        final = 70
        risk = "MEDIUM"
        action = "WARN"
        alert_reason = "Suspicious HTTP activity on custom backend port"
        if alert_reason not in reasons:
            reasons.append(alert_reason)
        event.update({
            "risk_score": final,
            "risk_level": risk,
            "risk_final_score": final,
            "severity": risk,
            "reasons": reasons,
            "action_taken": action
        })

    log_success = write_log(event)
    if log_success:
        safe_print(f"[{datetime.now()}] Successfully logged telemetry event: {event['event_id']} | Type: {event['event_type']} | URL: {url} | Risk: {event['risk_level']}")
    else:
        safe_print(f"ERROR: Failed to write telemetry log for event: {event['event_id']}")

    # Run AI scoring adapter for an additional opinion and attach results
    blended = float(final)
    try:
        ai_result = score_event(event)
        if isinstance(ai_result, dict):
            event["ai_risk_score"] = float(ai_result.get("risk_score", 0.0))
            event["ai_risk_level"] = ai_result.get("risk_level", "INFO")
            event["ai_reasons"] = ai_result.get("reasons", [])
            event["ai_confidence"] = float(ai_result.get("confidence", 0.0))
            try:
                blended = max(float(final), float(event.get("ai_risk_score", 0.0)))
            except Exception:
                blended = float(final)
    except Exception:
        # If AI scoring fails, continue with original score
        blended = float(final)

    # Include explicit quick-decision fields for browser extension consumers
    try:
        response = dict(event)
        response["decision_action"] = action
        # Confidence as a 0-100 score (blend of backend and AI opinions)
        try:
            response["decision_confidence"] = float(blended)
        except Exception:
            response["decision_confidence"] = 0.0

        # Redact query parameters and fragments from the URL before returning
        try:
            resp_url = response.get("url", "") or ""
            parsed = urlparse(resp_url)
            if parsed.scheme and parsed.netloc:
                sanitized = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            else:
                sanitized = ""
            response["url"] = sanitized
        except Exception:
            pass

        # Remove common sensitive fields from the response
        for sensitive in ("password", "cookie", "cookies", "auth", "authorization", "set_cookie"):
            if sensitive in response:
                response.pop(sensitive, None)

        return jsonify(response)
    except Exception:
        return jsonify(event)

# -------------------------
# MAIN API
# -------------------------
@app.route("/analyze", methods=["POST"])
def analyze():
    # Validate request
    data = get_request_data()
    if not data:
        return jsonify({"error": "Missing JSON body"}), 400
    ok, err = validate_event(data)
    if not ok:
        return jsonify({"error": "Validation failed", "reason": err}), 400
    return process_analysis_event(data, log_category="analysis")


@app.route("/extensions/check", methods=["POST"])
def extension_check():
    """API endpoint to check an extension's status against allow/deny lists.

    Expected JSON: {"extension_id": "<id>", "publisher": "<publisher>"}
    Returns JSON: {allowed: bool, action: str, reason: str}
    """
    data = get_request_data() or {}
    ext_id = data.get("extension_id") or data.get("id") or ""
    publisher = data.get("publisher") or data.get("publisher_email") or ""
    if not ext_id and not publisher:
        return jsonify({"error": "Missing extension_id or publisher"}), 400
    # Load current sanctioned extensions from disk (best-effort) so runtime updates take effect
    sanctioned_current = SANCTIONED_EXTENSIONS
    try:
        if os.path.exists(SAN_EXT_FILE):
            with open(SAN_EXT_FILE, "r", encoding="utf-8") as f:
                sanctioned_current = json.load(f)
    except Exception:
        sanctioned_current = SANCTIONED_EXTENSIONS

    decision = _decide_extension(ext_id, publisher, sanctioned=sanctioned_current)
    return jsonify(decision)


@app.route("/admin/extensions", methods=["GET", "POST"])
def admin_extensions():
    # Authorize admin request (supports legacy header or bearer token)
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401

    if request.method == "GET":
        return jsonify(SANCTIONED_EXTENSIONS)

    # POST - update allowlist/denylist
    data = get_request_data() or {}
    allow = data.get("allowlist", SANCTIONED_EXTENSIONS.get("allowlist", []))
    deny = data.get("denylist", SANCTIONED_EXTENSIONS.get("denylist", []))

    SANCTIONED_EXTENSIONS["allowlist"] = allow
    SANCTIONED_EXTENSIONS["denylist"] = deny

    # Persist to file
    try:
        with open(SAN_EXT_FILE, "w", encoding="utf-8") as f:
            json.dump(SANCTIONED_EXTENSIONS, f, indent=2)
    except Exception as e:
        safe_print("ADMIN_EXT_UPDATE_WRITE_ERROR:", e)
        return jsonify({"error": "failed to persist"}), 500
    # Audit the admin change
    try:
        audit_admin_action(request.remote_addr or "unknown", "update_extensions", {"allowlist_count": len(allow), "denylist_count": len(deny)})
    except Exception:
        pass
    return jsonify({"status": "ok"})


@app.route("/admin/keys", methods=["GET"])
def admin_list_keys():
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401
    keys = _load_admin_keys()
    # Do not expose secrets via API; return kid, created, retired
    out = []
    for k in keys:
        out.append({"kid": k.get("kid"), "created": k.get("created"), "retired": k.get("retired")})
    return jsonify({"keys": out}), 200


@app.route("/admin/key/retire", methods=["POST"])
def admin_key_retire():
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401
    data = get_request_data() or {}
    kid = data.get("kid")
    if not kid:
        return jsonify({"error": "missing kid"}), 400
    retire_after = int(data.get("retire_after_seconds", 0) or 0)
    retire_at = data.get("retire_at")
    keys = _load_admin_keys()
    found = False
    for k in keys:
        if k.get("kid") == kid:
            found = True
            if retire_after and retire_after > 0:
                rt = (datetime.now(ZoneInfo("Asia/Kolkata")) + timedelta(seconds=retire_after)).isoformat()
                k["retired"] = rt
            elif retire_at:
                # accept ISO-formatted retire_at
                try:
                    _ = datetime.fromisoformat(retire_at)
                    k["retired"] = retire_at
                except Exception:
                    return jsonify({"error": "invalid retire_at format"}), 400
            else:
                k["retired"] = datetime.now(ZoneInfo("Asia/Kolkata")).isoformat()
            break
    if not found:
        return jsonify({"error": "kid_not_found"}), 404
    if not _save_admin_keys(keys):
        return jsonify({"error": "failed_to_persist"}), 500
    audit_admin_action(request.remote_addr or "unknown", "retire_key", {"kid": kid})
    return jsonify({"status": "ok", "kid": kid, "retired": k.get("retired")}), 200


@app.route("/admin/key/cleanup", methods=["POST"])
def admin_key_cleanup():
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401
    data = get_request_data() or {}
    retention_days = None
    if data.get("retention_days") is not None:
        try:
            retention_days = int(data.get("retention_days"))
        except Exception:
            return jsonify({"error": "invalid retention_days"}), 400
    result = _cleanup_retired_keys(retention_days)
    audit_admin_action(request.remote_addr or "unknown", "cleanup_retired_keys", {"removed": result.get("removed"), "kept": result.get("kept")})
    return jsonify(result), 200

    # Audit the admin update via write_log so it flows to SIEM if configured
    try:
        audit_event = {
            "event_type": "admin_update",
            "admin_action": "update_extensions",
            "actor": request.remote_addr or "unknown",
            "details": {"allowlist_count": len(allow), "denylist_count": len(deny)}
        }
        write_log(audit_event)
        audit_admin_action(request.remote_addr or "unknown", "update_extensions", {"allowlist_count": len(allow), "denylist_count": len(deny)})
    except Exception:
        pass

    return jsonify({"status": "ok", "extensions": SANCTIONED_EXTENSIONS})


@app.route("/admin/telemetry/retention", methods=["GET", "POST"])
def admin_telemetry_retention():
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401

    global TELEMETRY_RETENTION_DAYS
    if request.method == "GET":
        return jsonify({"retention_days": TELEMETRY_RETENTION_DAYS})

    data = get_request_data() or {}
    days = int(data.get("retention_days", TELEMETRY_RETENTION_DAYS))
    TELEMETRY_RETENTION_DAYS = days
    audit_admin_action(request.remote_addr or "unknown", "set_telemetry_retention", {"retention_days": days})
    return jsonify({"status": "ok", "retention_days": TELEMETRY_RETENTION_DAYS})


@app.route("/admin/telemetry/purge", methods=["POST"])
def admin_telemetry_purge():
    """Purge telemetry older than configured retention (days)."""
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401

    cutoff = datetime.now(ZoneInfo("Asia/Kolkata")) - timedelta(days=TELEMETRY_RETENTION_DAYS)
    kept = []
    purged_count = 0
    try:
        if os.path.exists(LOG_FILE):
            with open(LOG_FILE, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        obj = json.loads(line)
                        ts = obj.get("timestamp")
                        if ts:
                            try:
                                tdt = datetime.fromisoformat(ts)
                            except Exception:
                                # If timestamp not parseable, keep by default
                                kept.append(obj)
                                continue
                            if tdt >= cutoff:
                                kept.append(obj)
                            else:
                                purged_count += 1
                        else:
                            kept.append(obj)
                    except Exception:
                        # Keep any unparsable lines
                        kept.append(line)

            # Rewrite file with kept entries
            with open(LOG_FILE, "w", encoding="utf-8") as f:
                for e in kept:
                    if isinstance(e, dict):
                        f.write(json.dumps(e) + "\n")
                    else:
                        f.write(e if isinstance(e, str) else json.dumps(e) + "\n")

        audit_admin_action(request.remote_addr or "unknown", "purge_telemetry", {"purged_count": purged_count})
        return jsonify({"status": "ok", "purged": purged_count}), 200
    except Exception as e:
        safe_print("PURGE_ERROR:", e)
        return jsonify({"error": "purge_failed"}), 500


@app.route("/admin/token", methods=["POST"])
def admin_token_issue():
    """Issue a short-lived JWT for admin operations. Requires `X-ADMIN-KEY` or existing admin bearer token."""
    # Allow token issuance using existing admin key
    key = request.headers.get("X-ADMIN-KEY", "")
    auth = request.headers.get("Authorization", "")
    allowed = False
    if key and ADMIN_API_KEY and key == ADMIN_API_KEY:
        allowed = True
    if auth.startswith("Bearer ") and ADMIN_API_KEY and auth.split(" ", 1)[1].strip() == ADMIN_API_KEY:
        allowed = True

    if not allowed:
        return jsonify({"error": "Unauthorized"}), 401

    # Issue JWT (prefer PyJWT when available, otherwise use HMAC fallback)
    now = datetime.utcnow()
    exp = now + timedelta(hours=1)
    jti = str(uuid.uuid4())
    payload = {
        "iss": "bdr-server",
        "sub": "admin",
        "role": "admin",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": jti,
    }

    try:
        if jwt:
            # Choose current key
            keys = _load_admin_keys()
            current = keys[0] if keys else None
            secret = (current.get("secret") if current else (ADMIN_JWT_SECRET or ADMIN_API_KEY))
            kid = (current.get("kid") if current else "default")
            token = jwt.encode(payload, secret, algorithm=ADMIN_JWT_ALGO, headers={"kid": kid})
            return jsonify({"token": token, "expires_at": exp.isoformat(), "jti": jti, "kid": kid}), 200
        else:
            raise RuntimeError("no_pyjwt")
    except Exception as e:
        safe_print("JWT_ISSUE_ERROR:", e)
        return jsonify({"error": "token_issue_failed"}), 500


@app.route("/monkey/event", methods=["POST"])
def monkey_event():
    """Receive Infection Monkey and backend attack telemetry and feed it into BDR."""
    data = get_request_data()
    if not data:
        return jsonify({"error": "Missing JSON body"}), 400

    monkey_data = dict(data)
    monkey_data.setdefault("source", "InfectionMonkey")
    monkey_data.setdefault("agent_type", "backend_attacker")
    monkey_data.setdefault("device_name", monkey_data.get("target_host", monkey_data.get("host", "infection-monkey")))
    monkey_data.setdefault("user_name", monkey_data.get("user_name", "infection-monkey"))
    monkey_data.setdefault("browser_name", monkey_data.get("browser_name", "backend"))
    monkey_data.setdefault("extension_version", monkey_data.get("extension_version", "monkey"))
    ok, err = validate_event(monkey_data)
    if not ok:
        return jsonify({"error": "Validation failed", "reason": err}), 400
    return process_analysis_event(monkey_data, log_category="monkey")


@app.route("/admin/token/revoke", methods=["POST"])
def admin_token_revoke():
    """Revoke a token by `jti` or raw token string. Requires admin auth."""
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401

    data = get_request_data() or {}
    jti = data.get("jti")
    token = data.get("token")
    if not jti and token:
        # try decode without verifying exp to extract jti
        try:
            decoded = jwt.decode(token, options={"verify_signature": False})
            jti = decoded.get("jti")
        except Exception:
            jti = None

    if not jti:
        return jsonify({"error": "missing jti or token"}), 400

    ok = _revoke_jti(jti)
    if ok:
        audit_admin_action(request.remote_addr or "unknown", "revoke_token", {"jti": jti})
        return jsonify({"status": "ok", "revoked": jti}), 200
    else:
        return jsonify({"error": "revoke_failed"}), 500


@app.route("/admin/token/revoked", methods=["GET"])
def admin_token_revoked_list():
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401
    revoked = sorted(list(_load_revoked_jtis()))
    return jsonify({"revoked": revoked}), 200


@app.route("/admin/key/rotate", methods=["POST"])
def admin_key_rotate():
    """Rotate signing key. Returns new `kid` and `secret`. Requires admin auth."""
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401

    # Load existing keys
    keys = _load_admin_keys()
    # Generate new key
    new_kid = str(uuid.uuid4())
    new_secret = os.urandom(32).hex()
    now_iso = datetime.now(ZoneInfo("Asia/Kolkata")).isoformat()
    new_key = {"kid": new_kid, "secret": new_secret, "created": now_iso, "retired": None}

    # Prepend new key and set as current
    existing = [k for k in keys if k.get("kid") != new_kid]
    keys = [new_key] + existing

    # Optional: schedule retirement for old keys via request JSON {"retire_after_seconds": N}
    data = get_request_data() or {}
    retire_after = int(data.get("retire_after_seconds", 0) or 0)
    if retire_after and existing:
        retire_time = (datetime.now(ZoneInfo("Asia/Kolkata")) + timedelta(seconds=retire_after)).isoformat()
        # mark first existing (previous current) as retired at retire_time
        existing[0]["retired"] = retire_time

    saved = _save_admin_keys(keys + existing, current=new_key)
    if not saved:
        return jsonify({"error": "key_rotate_failed"}), 500

    audit_admin_action(request.remote_addr or "unknown", "rotate_key", {"kid": new_kid, "retire_after_seconds": retire_after})
    return jsonify({"status": "ok", "kid": new_kid, "secret": new_secret, "retire_after_seconds": retire_after}), 200


@app.route("/admin/audit/upload", methods=["POST"])
def admin_audit_upload():
    """Trigger upload of the audit log to immutable storage (S3/GCS).

    Requires admin authorization and `AUDIT_UPLOAD_MODE` configuration.
    """
    if not is_admin_authorized(request):
        return jsonify({"error": "Unauthorized"}), 401

    if not upload_audit_file:
        return jsonify({"error": "uploader_not_available"}), 500

    ok = upload_audit_file(AUDIT_LOG_FILE)
    if ok:
        audit_admin_action(request.remote_addr or "unknown", "upload_audit", {})
        return jsonify({"status": "ok"}), 200
    else:
        return jsonify({"error": "upload_failed"}), 500

# -------------------------
# ALERT EVENT ENDPOINT
# -------------------------

@app.route("/event", methods=["POST"])
def log_alert_event():
    """Receive alert events from browser extension"""
    data = get_request_data()
    if not data:
        return jsonify({"error": "Missing JSON body"}), 400

    ok, err = validate_event(data)
    if not ok:
        return jsonify({"error": "Validation failed", "reason": err}), 400

    alert_event = build_common_metadata(data)
    alert_risk_level = data.get("risk_level") or data.get("severity", "UNKNOWN")
    alert_event.update({
        "log_category": "alert",
        "risk_level": alert_risk_level,
        "severity": alert_risk_level,
        "risk_score": data.get("risk_score", 0),
        "reasons": data.get("reasons", []),
        "action_taken": data.get("action_taken", "ALLOW"),
        "action_status": data.get("action_status", "issued"),
        "edr_agent_status": "pending",
        "edr_command_id": "",
        "edr_action_result": ""
    })

    log_success = write_log(alert_event)

    if log_success:
        safe_print(f"[{datetime.now()}] Alert logged: {alert_event['event_type']} | URL: {alert_event['url']} | Risk: {alert_event['risk_level']}")
        return jsonify({"status": "success", "alert_id": alert_event["event_id"]}), 200
    else:
        return jsonify({"error": "Failed to write alert event"}), 500

# -------------------------
# URL VISIT TRACKING ENDPOINT
# -------------------------
@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "running"}), 200

@app.route("/visit", methods=["POST"])
def log_url_visit():
    """Receive URL visit events from browser extension"""
    data = get_request_data()
    if not data:
        return jsonify({"error": "Missing JSON body"}), 400

    ok, err = validate_event(data)
    if not ok:
        return jsonify({"error": "Validation failed", "reason": err}), 400

    visit_event = build_common_metadata(data)
    visit_event.update({
        "log_category": "visit",
        "page_title": data.get("page_title", ""),
        "referrer": data.get("referrer", ""),
        "search_query": data.get("search_query", ""),
        "visit_duration_seconds": data.get("visit_duration_seconds"),
        "risk_score": data.get("risk_score", 0),
        "risk_level": data.get("risk_level", "LOW"),
        "severity": data.get("risk_level", "LOW"),
        "reasons": data.get("reasons", []),
        "action_taken": data.get("action_taken", "ALLOW"),
        "action_status": data.get("action_status", "logged"),
        "edr_agent_status": "completed",
        "edr_command_id": "",
        "edr_action_result": "no_action_required"
    })

    log_success = write_log(visit_event)

    if log_success:
        duration_str = f"{visit_event['visit_duration_seconds']}s" if visit_event['visit_duration_seconds'] else "ongoing"
        safe_print(f"[{datetime.now()}] URL Visit logged: {visit_event['url']} | Duration: {duration_str} | Title: {visit_event['page_title']}")
        return jsonify({"status": "success", "visit_id": visit_event["event_id"]}), 200
    else:
        return jsonify({"error": "Failed to write visit event"}), 500

# -------------------------
# HEARTBEAT ENDPOINT
# -------------------------
ACTIVE_CLIENTS = {}  # Track active extension clients

@app.route("/heartbeat", methods=["POST"])
def receive_heartbeat():
    """Receive heartbeat from browser extensions to monitor health"""
    data = get_request_data()
    if not data:
        return jsonify({"error": "Missing JSON body"}), 400
    device_name = data.get("device_name", "unknown")

    heartbeat_event = build_common_metadata(data)
    heartbeat_event.update({
        "log_category": "heartbeat",
        "event_type": "heartbeat",
        "device_name": device_name,
        "extension_uptime_seconds": data.get("extension_uptime_seconds", 0),
        "heartbeat_count": data.get("heartbeat_count", 0),
        "urls_analyzed": data.get("urls_analyzed", 0),
        "alerts_triggered": data.get("alerts_triggered", 0),
        "chrome_version": data.get("chrome_version", "unknown"),
        "status": "alive",
        "risk_score": 0,
        "risk_level": "INFO",
        "severity": "INFO",
        "reasons": [],
        "action_taken": "NONE",
        "action_status": "heartbeat_received",
        "edr_agent_status": "connected",
        "edr_command_id": "",
        "edr_action_result": "heartbeat_acknowledged"
    })

    ACTIVE_CLIENTS[device_name] = {
        "last_heartbeat": datetime.now(ZoneInfo("Asia/Kolkata")).isoformat(),
        "uptime": heartbeat_event["extension_uptime_seconds"],
        "version": heartbeat_event["extension_version"]
    }

    log_success = write_log(heartbeat_event)

    if log_success:
        safe_print(f"[{datetime.now()}] Heartbeat #{heartbeat_event['heartbeat_count']} from {device_name} - Uptime: {heartbeat_event['extension_uptime_seconds']}s")
        return jsonify({
            "status": "success",
            "heartbeat_id": heartbeat_event["event_id"],
            "server_time": datetime.now(ZoneInfo("Asia/Kolkata")).isoformat()
        }), 200
    else:
        return jsonify({"error": "Failed to write heartbeat event"}), 500

# -------------------------
# EDR AGENT INTEGRATION ENDPOINT
# -------------------------
EDR_COMMANDS = {}  # Track EDR agent commands
try:
    from edr_store import load_commands, save_commands
    loaded = load_commands()
    if isinstance(loaded, dict):
        EDR_COMMANDS.update(loaded)
except Exception:
    # If persistence unavailable, continue with in-memory store
    pass

@app.route("/edr/command", methods=["POST"])
def send_edr_command():
    """Send command to EDR agent"""
    data = get_request_data()
    if not data:
        return jsonify({"error": "Missing JSON body"}), 400
    command_id = str(uuid.uuid4())
    
    edr_command = {
        "command_id": command_id,
        "timestamp": datetime.now(ZoneInfo("Asia/Kolkata")).isoformat(),
        "event_id": data.get("event_id", ""),
        "correlation_id": data.get("correlation_id", ""),
        "incident_id": data.get("incident_id", ""),
        "command_type": data.get("command_type", "BLOCK"),
        "target_url": data.get("target_url", ""),
        "target_hash": data.get("target_hash", ""),
        "target_process": data.get("target_process", ""),
        "priority": data.get("priority", "HIGH"),
        "status": "PENDING",
        "agent_id": data.get("agent_id", "unknown")
    }
    
    EDR_COMMANDS[command_id] = edr_command
    try:
        save_commands(EDR_COMMANDS)
    except Exception:
        pass
    # Log the EDR command event
    edr_event = build_common_metadata(data, correlation_id=edr_command["correlation_id"])
    edr_event.update({
        "event_type": "edr_command",
        "log_category": "edr_command",
        "command_id": command_id,
        "command_type": edr_command["command_type"],
        "target_url": edr_command["target_url"],
        "target_hash": edr_command["target_hash"],
        "target_process": edr_command["target_process"],
        "priority": edr_command["priority"],
        "agent_id": edr_command["agent_id"],
        "edr_agent_status": "command_sent",
        "edr_command_id": command_id,
        "edr_action_result": "pending"
    })
    
    log_success = write_log(edr_event)
    
    if log_success:
        safe_print(f"[{datetime.now()}] EDR Command sent: {command_id} | Type: {edr_command['command_type']} | Target: {edr_command['target_url']}")
        return jsonify({
            "status": "success",
            "command_id": command_id,
            "message": f"EDR command {command_id} sent to agent {edr_command['agent_id']}"
        }), 200
    else:
        return jsonify({"error": "Failed to log EDR command"}), 500

@app.route("/edr/result", methods=["POST"])
def receive_edr_result():
    """Receive EDR agent command execution result"""
    data = get_request_data()
    if not data:
        return jsonify({"error": "Missing JSON body"}), 400
    command_id = data.get("command_id", "")
    
    if command_id in EDR_COMMANDS:
        EDR_COMMANDS[command_id].update({
            "status": data.get("status", "COMPLETED"),
            "result": data.get("result", ""),
            "execution_time": data.get("execution_time", 0),
            "error_message": data.get("error_message", "")
        })
        
        # Log the EDR result event
        edr_result_event = build_common_metadata(data)
        edr_result_event.update({
            "event_type": "edr_result",
            "log_category": "edr_result",
            "command_id": command_id,
            "command_status": EDR_COMMANDS[command_id]["status"],
            "execution_result": EDR_COMMANDS[command_id]["result"],
            "execution_time": EDR_COMMANDS[command_id]["execution_time"],
            "error_message": EDR_COMMANDS[command_id]["error_message"],
            "edr_agent_status": "completed",
            "edr_command_id": command_id,
            "edr_action_result": EDR_COMMANDS[command_id]["status"]
        })
        
        # persist updated command state
        try:
            save_commands(EDR_COMMANDS)
        except Exception:
            pass

        log_success = write_log(edr_result_event)
        
        if log_success:
            safe_print(f"[{datetime.now()}] EDR Result received: {command_id} | Status: {EDR_COMMANDS[command_id]['status']} | Result: {EDR_COMMANDS[command_id]['result']}")
            return jsonify({
                "status": "success",
                "command_id": command_id,
                "message": f"EDR command {command_id} result received"
            }), 200
        else:
            return jsonify({"error": "Failed to log EDR result"}), 500
    else:
        return jsonify({"error": "Command ID not found"}), 404

@app.route("/edr/commands", methods=["GET"])
def get_edr_commands():
    """Get list of EDR commands"""
    return jsonify({
        "total_commands": len(EDR_COMMANDS),
        "commands": list(EDR_COMMANDS.values()),
        "server_time": datetime.now(ZoneInfo("Asia/Kolkata")).isoformat()
    }), 200

# -------------------------
# ACTIVE CLIENTS ENDPOINT
# -------------------------
@app.route("/clients", methods=["GET"])
def get_active_clients():
    """Get list of active connected clients"""
    return jsonify({
        "total_active_clients": len(ACTIVE_CLIENTS),
        "clients": ACTIVE_CLIENTS,
        "server_time": datetime.now(ZoneInfo("Asia/Kolkata")).isoformat()
    }), 200

# -------------------------
# RUN SERVER
# -------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050, debug=False)
