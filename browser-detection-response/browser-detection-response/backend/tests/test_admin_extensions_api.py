import os
import sys
import json

HERE = os.path.dirname(__file__)
BACKEND_ROOT = os.path.abspath(os.path.join(HERE, ".."))
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

import importlib
mod = importlib.import_module("app")
app = mod.app
SANCTIONED_EXTENSIONS = mod.SANCTIONED_EXTENSIONS
SAN_EXT_FILE = mod.SAN_EXT_FILE


def test_admin_extensions_unauthorized():
    client = app.test_client()
    resp = client.get("/admin/extensions")
    assert resp.status_code == 401


def test_admin_extensions_update_and_persist():
    client = app.test_client()
    # set test key on module for this test
    mod.ADMIN_API_KEY = "unit-test-key"

    new = {"allowlist": ["a.example.com"], "denylist": ["b.example.net"]}

    # POST update
    resp = client.post("/admin/extensions", headers={"X-ADMIN-KEY": "unit-test-key"}, json=new)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "ok"
    assert SANCTIONED_EXTENSIONS["allowlist"] == new["allowlist"]

    # File persisted
    assert os.path.exists(SAN_EXT_FILE)
    with open(SAN_EXT_FILE, "r", encoding="utf-8") as f:
        disk = json.load(f)
    assert disk["allowlist"] == new["allowlist"]
