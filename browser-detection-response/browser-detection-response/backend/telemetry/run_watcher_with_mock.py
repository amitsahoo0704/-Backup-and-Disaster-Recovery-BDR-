import os
import json
import importlib.util
from pathlib import Path

HERE = Path(__file__).parent
WATCHER_PATH = HERE / "watcher.py"
TELEMETRY_FILE = HERE.parent / "telemetry_log.json"
SENT_FILE = HERE / "sent_incidents.jsonl"

spec = importlib.util.spec_from_file_location("watcher", str(WATCHER_PATH))
watcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watcher)

# Override telemetry path to the known telemetry_log.json in this repo
watcher.TELEMETRY_PATH = str(TELEMETRY_FILE)

def mock_send_alerts(incidents):
    try:
        with open(SENT_FILE, "a", encoding="utf-8") as f:
            for inc in incidents:
                f.write(json.dumps(inc, ensure_ascii=False) + "\n")
        print(f"mock_send_alerts: persisted {len(incidents)} incidents to {SENT_FILE}")
        return True
    except Exception as e:
        print("mock_send_alerts: error", e)
        return False


watcher.send_alerts = mock_send_alerts

if __name__ == "__main__":
    print("run_watcher_with_mock: TELEMETRY_FILE=", watcher.TELEMETRY_PATH)
    n = watcher.process_new_events()
    print("run_watcher_with_mock: processed lines:", n)
