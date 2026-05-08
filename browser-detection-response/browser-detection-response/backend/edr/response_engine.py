"""Phase 3: Browser active response engine.

Reads `backend/edr/alerts.jsonl`, maps recommended actions to agent commands,
writes commands to `backend/edr/commands.jsonl` and notifies the Wazuh manager
via `wazuh_connector.send_alerts` when available.
"""
from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, List


BASE = Path(__file__).resolve().parents[2]
import sys
backend_dir = str(Path(__file__).resolve().parents[1])
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

try:
    import wazuh_connector
except Exception:
    wazuh_connector = None


ALERTS = Path(__file__).resolve().parents[1] / "edr" / "alerts.jsonl"
COMMANDS = Path(__file__).resolve().parents[1] / "edr" / "commands.jsonl"


def _map_action(alert: Dict[str, Any]) -> Dict[str, Any]:
    rec = alert.get("recommended_action", "ALLOW")
    url = alert.get("url")
    event_id = alert.get("event_id") or str(uuid.uuid4())

    if rec == "BLOCK":
        return {
            "command_id": str(uuid.uuid4()),
            "event_id": event_id,
            "action": "browser_block_url",
            "target": url,
            "issued_at": datetime.utcnow().isoformat() + "Z",
            "status": "queued",
        }
    elif rec == "WARN":
        return {
            "command_id": str(uuid.uuid4()),
            "event_id": event_id,
            "action": "browser_warn_user",
            "target": url,
            "message": "Suspicious site detected; proceed with caution.",
            "issued_at": datetime.utcnow().isoformat() + "Z",
            "status": "queued",
        }
    else:
        return {
            "command_id": str(uuid.uuid4()),
            "event_id": event_id,
            "action": "noop",
            "issued_at": datetime.utcnow().isoformat() + "Z",
            "status": "skipped",
        }


def run(dry_run: bool = False) -> List[Dict[str, Any]]:
    if not ALERTS.exists():
        print("response_engine: no alerts file found at", ALERTS)
        return []

    commands: List[Dict[str, Any]] = []
    with open(ALERTS, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except Exception:
                continue

            cmd = _map_action(alert)
            commands.append(cmd)

    if not commands:
        print("response_engine: no commands to issue")
        return []

    # write commands
    if not dry_run:
        with open(COMMANDS, "a", encoding="utf-8") as out:
            for c in commands:
                out.write(json.dumps(c, ensure_ascii=False) + "\n")

    # notify manager (best-effort)
    if wazuh_connector is not None:
        payload = {"response_commands": commands}
        try:
            ok = wazuh_connector.send_alerts([{"type": "response_batch", "commands": commands}])
            print("response_engine: notified manager ->", ok)
        except Exception as e:
            print("response_engine: manager notification failed:", e)
    else:
        print("response_engine: wazuh_connector not available; skipping notify")

    print(f"response_engine: issued {len(commands)} command(s)")
    return commands


if __name__ == "__main__":
    run(dry_run=False)
