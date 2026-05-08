import os
import json
from urllib.parse import urlparse, urlunparse

from datetime import datetime, timezone
import base64

# Local safe print to avoid import cycles or package import issues
def safe_print(*args, **kwargs):
    try:
        print(*args, **kwargs)
    except OSError:
        pass
    except UnicodeEncodeError:
        pass


def _ensure_dir(path):
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        try:
            os.makedirs(d, exist_ok=True)
        except Exception:
            pass

try:
    from ..config import TELEMETRY_PATH, REDACT_FIELDS, ENCRYPTION_ENABLED, ENCRYPTION_KEY, TELEMETRY_MAX_BYTES, TELEMETRY_ROTATE_COUNT
except Exception:
    # fallback when module executed as script
    from config import TELEMETRY_PATH, REDACT_FIELDS, ENCRYPTION_ENABLED, ENCRYPTION_KEY, TELEMETRY_MAX_BYTES, TELEMETRY_ROTATE_COUNT

# Try to import Fernet for optional encryption; fall back gracefully if missing
_Fernet = None
if ENCRYPTION_ENABLED and ENCRYPTION_KEY:
    try:
        from cryptography.fernet import Fernet
        _Fernet = Fernet(ENCRYPTION_KEY.encode() if isinstance(ENCRYPTION_KEY, str) else ENCRYPTION_KEY)
    except Exception as e:
        safe_print("telemetry: cryptography.Fernet unavailable or key invalid; encryption disabled", e)
        _Fernet = None
    pass


def _redact_url(url):
    if not url:
        return url
    try:
        parsed = urlparse(url)
        # remove query and fragment
        redacted = parsed._replace(query="", fragment="")
        return urlunparse(redacted)
    except Exception:
        return ""


def _mask_sensitive(obj):
    """Recursively redact sensitive keys in dicts/lists."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k.lower() in REDACT_FIELDS:
                out[k] = "REDACTED"
            elif k == "url":
                out[k] = _redact_url(v)
            else:
                out[k] = _mask_sensitive(v)
        return out
    elif isinstance(obj, list):
        return [_mask_sensitive(i) for i in obj]
    else:
        return obj


def write_event(event: dict, path: str = None) -> bool:
    """Write a single event as a JSON-line after masking sensitive fields.

    Returns True on success.
    """
    try:
        if not isinstance(event, dict):
            return False

        out_event = _mask_sensitive(event)
        # ensure timestamp if not present
        if "timestamp" not in out_event:
            out_event["timestamp"] = datetime.now(timezone.utc).isoformat()

        target = path or TELEMETRY_PATH
        _ensure_dir(target)

        # Rotate if file exceeds configured maximum size
        try:
            if os.path.exists(target) and os.path.getsize(target) >= TELEMETRY_MAX_BYTES:
                # rotate files: telemetry.jsonl -> telemetry.jsonl.YYYYMMDDHHMMSS
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
                rotated = f"{target}.{stamp}"
                try:
                    os.rename(target, rotated)
                except Exception:
                    pass
                # cleanup older rotations
                try:
                    base = os.path.basename(target)
                    dirp = os.path.dirname(target) or "."
                    matches = sorted([os.path.join(dirp, f) for f in os.listdir(dirp) if f.startswith(base + ".")])
                    if len(matches) > TELEMETRY_ROTATE_COUNT:
                        for old in matches[:-TELEMETRY_ROTATE_COUNT]:
                            try:
                                os.remove(old)
                            except Exception:
                                pass
                except Exception:
                    pass

        except Exception:
            pass

        # Prepare payload line
        line = json.dumps(out_event, ensure_ascii=False)

        # Encrypt line if enabled and Fernet available
        try:
            if _Fernet is not None:
                enc = _Fernet.encrypt(line.encode("utf-8"))
                to_write = base64.b64encode(enc).decode("ascii") + "\n"
            else:
                to_write = line + "\n"
        except Exception as e:
            safe_print("telemetry: encryption failed, writing plain text", e)
            to_write = line + "\n"

        with open(target, "a", encoding="utf-8") as f:
            f.write(to_write)

        safe_print("TERMINAL_TELEMETRY_WRITTEN:", json.dumps({"event_id": out_event.get("event_id"), "type": out_event.get("event_type")}))
        return True
    except Exception as e:
        try:
            safe_print("TELEMETRY_WRITE_ERROR:", e)
        except Exception:
            pass
        return False
