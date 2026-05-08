import os
import sys
import json
import importlib

HERE = os.path.dirname(__file__)
BACKEND_ROOT = os.path.abspath(os.path.join(HERE, ".."))
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

mod = importlib.import_module("app")
app = mod.app


def test_issue_and_use_jwt():
    client = app.test_client()
    # ensure api key is set for test
    mod.ADMIN_API_KEY = "unit-test-key"
    mod.ADMIN_JWT_SECRET = "unit-test-secret"

    # Request token using X-ADMIN-KEY
    resp = client.post("/admin/token", headers={"X-ADMIN-KEY": "unit-test-key"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert "token" in data
    token = data["token"]

    # Use token to POST admin extensions
    new = {"allowlist": ["x.example"], "denylist": ["y.example"]}
    resp2 = client.post("/admin/extensions", headers={"Authorization": f"Bearer {token}"}, json=new)
    assert resp2.status_code == 200
    disk_path = mod.SAN_EXT_FILE
    assert os.path.exists(disk_path)
    with open(disk_path, "r", encoding="utf-8") as f:
        disk = json.load(f)
    assert disk["allowlist"] == new["allowlist"]
