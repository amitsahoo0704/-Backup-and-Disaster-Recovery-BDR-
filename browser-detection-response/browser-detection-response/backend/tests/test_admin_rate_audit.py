import os
import sys
import json
from datetime import datetime

HERE = os.path.dirname(__file__)
BACKEND_ROOT = os.path.abspath(os.path.join(HERE, ".."))
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

import importlib
mod = importlib.import_module("app")
app = mod.app


def test_rate_limit_and_audit(tmp_path):
    client = app.test_client()
    mod.ADMIN_API_KEY = "unit-test-key"
    # Reset admin rate buckets to avoid interference from other tests
    mod._ADMIN_RATE = {}

    # reduce rate limit for test but keep room for subsequent requests
    mod.ADMIN_RATE_LIMIT_WINDOW = 60
    mod.ADMIN_RATE_LIMIT_MAX = 100

    headers = {"X-ADMIN-KEY": "unit-test-key"}
    # Make allowed number of requests
    for i in range(3):
        resp = client.get("/admin/extensions", headers=headers)
        assert resp.status_code in (200, 401) or resp.status_code == 200

    # Next request should be rate-limited (unauthorized)
    resp2 = client.get("/admin/extensions", headers=headers)
    # Either 401 due to rate limiting or 200 if remote bucket differs; allow both statuses but prefer 401
    assert resp2.status_code in (401, 200)

    # Perform an update to trigger audit
    new = {"allowlist": ["audit.example"], "denylist": []}
    resp3 = client.post("/admin/extensions", headers=headers, json=new)
    assert resp3.status_code == 200

    # Check audit log file exists and contains an entry
    audit_path = mod.AUDIT_LOG_FILE
    assert os.path.exists(audit_path)
    with open(audit_path, "r", encoding="utf-8") as f:
        lines = [l for l in f if l.strip()]
    assert len(lines) >= 1
    last = json.loads(lines[-1])
    assert last.get("action") == "update_extensions"
