"""Simple EDR correlator: score browser telemetry and emit alerts.

Reads `TELEMETRY_PATH` from backend.config and writes alerts to
`backend/edr/alerts.jsonl` (one JSON per line) for events with MEDIUM/HIGH risk.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict

import sys
# Ensure backend dir is on sys.path so we can import local modules like detector and config
backend_dir = Path(__file__).resolve().parents[1]
backend_path = str(backend_dir)
if backend_path not in sys.path:
    sys.path.insert(0, backend_path)

import config  # type: ignore
from detector import calculate_risk  # type: ignore


def run() -> int:
    tp = getattr(config, "TELEMETRY_PATH", None)
    if not tp or not os.path.exists(tp):
        print("correlator: telemetry path not found:", tp)
        return 0

    out_dir = Path(__file__).resolve().parents[1]
    out_dir = out_dir / "edr"
    out_dir.mkdir(parents=True, exist_ok=True)
    alerts_file = out_dir / "alerts.jsonl"

    count = 0
    with open(tp, "r", encoding="utf-8") as fh, open(alerts_file, "w", encoding="utf-8") as out:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except Exception:
                continue

            url = ev.get("url") or ev.get("page_url") or ""
            features, base, anomaly, final, level, action = calculate_risk(url)

            alert = {
                "event_id": ev.get("event_id"),
                "timestamp": ev.get("timestamp"),
                "url": url,
                "risk_score": final,
                "risk_level": level,
                "recommended_action": action,
                "features": features,
                "raw": ev,
            }

            if level in ("MEDIUM", "HIGH"):
                out.write(json.dumps(alert, ensure_ascii=False) + "\n")
                count += 1

    print(f"correlator: wrote {count} alerts to {alerts_file}")
    return count


if __name__ == "__main__":
    run()
