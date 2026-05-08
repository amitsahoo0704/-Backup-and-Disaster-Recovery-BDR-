"""Simple configuration for BDR telemetry and privacy defaults."""
import os

BASE_DIR = os.path.dirname(__file__)

# Default telemetry output path (JSON-lines)
TELEMETRY_PATH = os.environ.get("BDR_TELEMETRY_PATH") or os.path.join(BASE_DIR, "telemetry.jsonl")

# Fields to redact (lowercase matching)
REDACT_FIELDS = set(["password", "passwd", "ssn", "secret", "authorization", "token", "auth", "cookie"])

# Retention in days for log rotation (not implemented here)
LOG_RETENTION_DAYS = int(os.environ.get("BDR_LOG_RETENTION_DAYS", "30"))

# Encryption disabled by default; placeholder for future
ENCRYPTION_ENABLED = os.environ.get("BDR_TELEMETRY_ENCRYPT", "false").lower() in ("1", "true", "yes")
ENCRYPTION_KEY = os.environ.get("BDR_TELEMETRY_KEY")
# Rotate telemetry when it exceeds this many bytes (default 5 MB)
TELEMETRY_MAX_BYTES = int(os.environ.get("BDR_TELEMETRY_MAX_BYTES", str(5 * 1024 * 1024)))
# Keep this many rotated files (oldest removed)
TELEMETRY_ROTATE_COUNT = int(os.environ.get("BDR_TELEMETRY_ROTATE_COUNT", "5"))

# EDR commands persistent store
EDR_COMMANDS_PATH = os.environ.get("BDR_EDR_COMMANDS_PATH") or os.path.join(BASE_DIR, "..", "models", "edr_commands.json")
ALERTS_PATH = os.environ.get("BDR_ALERTS_PATH") or os.path.join(BASE_DIR, "..", "models", "alerts.jsonl")
XDR_API_URL = os.environ.get("BDR_XDR_API_URL") or None
WAZUH_API_URL = os.environ.get("BDR_WAZUH_API_URL") or None
WAZUH_API_USER = os.environ.get("BDR_WAZUH_API_USER") or None
WAZUH_API_PASSWORD = os.environ.get("BDR_WAZUH_API_PASSWORD") or None

# Shared secret for HMAC-signed telemetry (optional)
TELEMETRY_SHARED_SECRET = os.environ.get("BDR_TELEMETRY_SHARED_SECRET")
