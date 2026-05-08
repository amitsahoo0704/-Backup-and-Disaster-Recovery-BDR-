import os
import sys
import json
from datetime import datetime, timedelta

HERE = os.path.dirname(__file__)
BACKEND_ROOT = os.path.abspath(os.path.join(HERE, ".."))
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

import importlib
mod = importlib.import_module("app")
app = mod.app


def write_log_file(entries):
    path = mod.LOG_FILE
    with open(path, "w", encoding="utf-8") as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")


def read_log_file():
    path = mod.LOG_FILE
    with open(path, "r", encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def test_retention_and_purge(tmp_path):
    client = app.test_client()
    mod.ADMIN_API_KEY = "unit-test-key"
    # Reset admin rate buckets to avoid interference from other tests
    mod._ADMIN_RATE = {}

    from zoneinfo import ZoneInfo
    now = datetime.now(ZoneInfo("Asia/Kolkata"))
    old = (now - timedelta(days=100)).isoformat()
    recent = (now - timedelta(days=1)).isoformat()

    entries = [
        {"event_id": "old1", "timestamp": old, "event_type": "visit"},
        {"event_id": "new1", "timestamp": recent, "event_type": "visit"}
    ]

    write_log_file(entries)

    # Ensure retention default exists
    resp = client.get("/admin/telemetry/retention", headers={"X-ADMIN-KEY": "unit-test-key"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert "retention_days" in data

    # Set retention to 30 days
    resp2 = client.post("/admin/telemetry/retention", headers={"X-ADMIN-KEY": "unit-test-key"}, json={"retention_days": 30})
    assert resp2.status_code == 200

    # Purge old entries
    resp3 = client.post("/admin/telemetry/purge", headers={"X-ADMIN-KEY": "unit-test-key"})
    assert resp3.status_code == 200
    data3 = resp3.get_json()
    assert data3.get("purged", 0) >= 1

    # Remaining log should include only recent
    remaining = read_log_file()
    ids = [r.get("event_id") for r in remaining]
    assert "new1" in ids
    assert "old1" not in ids
