#!/usr/bin/env python3
"""Run the watcher and forward high-value incidents to a local Wazuh bridge.

This script locates the repository telemetry file, injects a send_alerts
implementation that POSTs to the local bridge, resets watcher state, and
processes new events.
"""
from __future__ import annotations

import json
import argparse
from pathlib import Path
from typing import List, Dict
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


def find_telemetry_file(watcher_module) -> Path:
    # Try to find telemetry file relative to the backend package
    base = Path(watcher_module.__file__).resolve().parent
    # common locations to try upwards
    for p in (base, base.parent, base.parent.parent, base.parent.parent.parent):
        candidate = p / "telemetry_log.json"
        if candidate.exists():
            return candidate
    # fallback to models/batch if telemetry not present
    candidate = base.parent.parent / "models" / "batch_results.jsonl"
    if candidate.exists():
        return candidate
    raise FileNotFoundError("Could not locate telemetry file")


def post_to_bridge(url: str, payload: Dict) -> bool:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        resp = urlopen(req, timeout=15)
        _ = resp.read()
        return True
    except Exception:
        return False


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bridge", default="http://127.0.0.1:5501/wazuh-event")
    args = parser.parse_args()

    # import watcher as module by file location to avoid package import issues
    import importlib.util
    watcher_file = Path(__file__).resolve().parent / "watcher.py"
    spec = importlib.util.spec_from_file_location("watcher", str(watcher_file))
    watcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(watcher)

    # locate telemetry file and set in watcher
    telem = find_telemetry_file(watcher)
    watcher.TELEMETRY_PATH = str(telem)
    print(f"Using telemetry file: {watcher.TELEMETRY_PATH}")

    # inject send_alerts
    def _send_alerts(incidents: List[Dict]) -> bool:
        ok_all = True
        for inc in incidents:
            ok = post_to_bridge(args.bridge, inc)
            print(f"forwarded incident {inc.get('event_id','?')} -> {ok}")
            ok_all = ok_all and ok
        return ok_all

    watcher.send_alerts = _send_alerts

    # reset watcher state so we process from top
    try:
        watcher._save_state({"last_line": 0})
    except Exception:
        pass

    processed = watcher.process_new_events()
    print(f"watcher runner: processed lines: {processed}")


if __name__ == "__main__":
    main()
