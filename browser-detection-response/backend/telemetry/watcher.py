import json
import os
from pathlib import Path
from typing import List, Dict
import importlib.util

# Load config.py directly to avoid relative import issues when executed as a script
BASE_DIR = os.path.dirname(os.path.dirname(__file__))
_config_path = os.path.join(BASE_DIR, "config.py")
if os.path.exists(_config_path):
    spec = importlib.util.spec_from_file_location("bdr_config", _config_path)
    _cfg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(_cfg)
    TELEMETRY_PATH = getattr(_cfg, "TELEMETRY_PATH", None)
else:
    TELEMETRY_PATH = None

# Load wazuh_connector as a module (fallback to requests-mocked behavior if missing)
_wpath = os.path.join(BASE_DIR, "wazuh_connector.py")
if os.path.exists(_wpath):
    spec2 = importlib.util.spec_from_file_location("wazuh_connector", _wpath)
    _wmod = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(_wmod)
    send_alerts = getattr(_wmod, "send_alerts")
else:
    def send_alerts(incidents: List[Dict]) -> bool:
        print("watcher: wazuh_connector not present, skipping send")
        return False


STATE_FILE = os.path.join(os.path.dirname(__file__), "watcher_state.json")


def _load_state() -> Dict:
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"last_line": 0}


def _save_state(state: Dict):
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f)
    except Exception:
        pass


def _is_high_value(event: Dict) -> bool:
    # Criteria from design doc: executable downloads, credential submission, suspicious domains,
    # or explicit HIGH risk level.
    try:
        if event.get("is_executable_download"):
            return True
        if event.get("credential_submission"):
            return True
        if event.get("risk_level") == "HIGH":
            return True
        # Login keywords on non-HTTPS sites are high value
        if event.get("feature_login_keywords") and event.get("url", "").startswith("http://"):
            return True
    except Exception:
        return False
    return False


def _map_incident(event: Dict) -> Dict:
    return {
        "device": event.get("device_name") or event.get("device") or "unknown",
        "risk": event.get("risk_level") or event.get("severity") or "UNKNOWN",
        "reason": ", ".join(event.get("reasons", [])) or event.get("page_title", ""),
        "event_id": event.get("event_id"),
        "timestamp": event.get("timestamp"),
        "url": event.get("url"),
        "user": event.get("user_name"),
        "raw": event,
    }


def process_new_events() -> int:
    path = TELEMETRY_PATH
    if not path or not os.path.exists(path):
        print("watcher: telemetry file not found:", path)
        return 0

    state = _load_state()
    last = int(state.get("last_line", 0))

    processed = 0
    incidents: List[Dict] = []

    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    total = len(lines)
    if last >= total:
        print("watcher: no new lines")
        return 0

    for i in range(last, total):
        line = lines[i].strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            # Skip malformed lines
            continue

        if _is_high_value(ev):
            incidents.append(_map_incident(ev))

        processed += 1

    # If we have incidents, attempt to send
    if incidents:
        ok = send_alerts(incidents)
        print(f"watcher: sent {len(incidents)} incidents ->", ok)
    else:
        print("watcher: no high-value incidents found")

    # update state
    state["last_line"] = total
    _save_state(state)
    return processed


if __name__ == "__main__":
    n = process_new_events()
    print("watcher: processed lines:", n)
