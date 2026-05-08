"""Escalation helpers: write alerts to file, persist as EDR commands, or POST to XDR."""
import json
import os
import uuid
from typing import List, Dict

try:
    from .config import ALERTS_PATH, EDR_COMMANDS_PATH, XDR_API_URL
except Exception:
    from config import ALERTS_PATH, EDR_COMMANDS_PATH, XDR_API_URL

try:
    from . import edr_store
except Exception:
    import edr_store

try:
    import requests
except Exception:
    requests = None


def escalate_to_file(incidents: List[Dict], path: str = None) -> bool:
    target = path or ALERTS_PATH
    d = os.path.dirname(target)
    if d and not os.path.isdir(d):
        try:
            os.makedirs(d, exist_ok=True)
        except Exception:
            pass
    try:
        with open(target, "a", encoding="utf-8") as f:
            for inc in incidents:
                f.write(json.dumps(inc, ensure_ascii=False) + "\n")
        return True
    except Exception:
        return False


def escalate_to_edr(incidents: List[Dict]) -> bool:
    """Map incidents to persistent EDR commands and save them.

    Each incident becomes a command with a generated id.
    """
    try:
        commands = edr_store.load_commands() or {}
    except Exception:
        commands = {}

    for inc in incidents:
        cmd_id = str(uuid.uuid4())
        cmd = {
            "command_id": cmd_id,
            "timestamp": datetime_now_iso(),
            "incident": inc,
            "command_type": "INVESTIGATE" if inc.get("risk") != "HIGH" else "ISOLATE",
            "status": "PENDING",
        }
        commands[cmd_id] = cmd

    try:
        return edr_store.save_commands(commands)
    except Exception:
        return False


def escalate_post(incidents: List[Dict], url: str = None) -> bool:
    target = url or XDR_API_URL
    if not target:
        return False
    if requests is None:
        return False
    try:
        resp = requests.post(target, json={"incidents": incidents}, timeout=10)
        return resp.status_code >= 200 and resp.status_code < 300
    except Exception:
        return False


def escalate_to_wazuh(incidents: List[Dict]) -> bool:
    try:
        from wazuh_connector import send_alerts
    except Exception:
        try:
            from .wazuh_connector import send_alerts
        except Exception:
            return False
    try:
        return send_alerts(incidents)
    except Exception:
        return False


def datetime_now_iso():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()
