"""Runner to forward watcher alerts to a real Wazuh API using backend.wazuh_connector.

Usage (PowerShell):
$env:WAZUH_API_URL='http://192.168.63.1:5501/wazuh-event'; $env:WAZUH_API_KEY='BASE64KEY'; python run_watcher_forward_to_wazuh.py

This script monkeypatches the watcher.send_alerts to use wazuh_connector.send_alerts
and runs `process_new_events()` once for a quick test.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def main() -> None:
    # Make sure backend package root is on sys.path so we can import telemetry.watcher
    repo_backend = Path(__file__).resolve().parents[1]
    if str(repo_backend) not in sys.path:
        sys.path.insert(0, str(repo_backend))

    # Import local modules (telemetry.watcher)
    try:
        from telemetry import watcher
    except Exception as exc:
        print("Failed to import telemetry.watcher:", exc)
        raise

    try:
        import wazuh_connector
    except Exception as exc:
        print("Failed to import wazuh_connector:", exc)
        raise

    # Info
    print("WAZUH_API_URL=", os.environ.get("WAZUH_API_URL"))
    print("WAZUH_API_KEY set:", bool(os.environ.get("WAZUH_API_KEY")))
    if os.environ.get("WAZUH_MANAGER_IP"):
        print("WAZUH_MANAGER_IP=", os.environ.get("WAZUH_MANAGER_IP"))

    # Monkeypatch watcher to use the real connector
    watcher.send_alerts = wazuh_connector.send_alerts

    print("Starting watcher -> Wazuh forwarder test")
    try:
        result = watcher.process_new_events()
        print("watcher.process_new_events() returned:", result)
    except Exception as exc:
        print("Error running watcher.process_new_events():", exc)


if __name__ == "__main__":
    main()
