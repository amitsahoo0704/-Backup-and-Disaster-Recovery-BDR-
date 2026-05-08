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
# Ensure tests run with a deterministic sanctioned extensions set
TEST_SANCTIONED = {"allowlist": ["good-extension-id"], "denylist": ["bad-extension-id"]}


def test_extension_allowlisted():
    # Test decision helper directly for determinism
    data = mod._decide_extension("good-extension-id", sanctioned=TEST_SANCTIONED)
    assert data["allowed"] is True
    assert data["action"] == "ALLOW"


def test_extension_denylisted():
    data = mod._decide_extension("bad-extension-id", sanctioned=TEST_SANCTIONED)
    assert data["allowed"] is False
    assert data["action"] == "BLOCK"


def test_extension_unknown_warns():
    data = mod._decide_extension("some-random-ext", sanctioned=TEST_SANCTIONED)
    assert data["action"] == "WARN"
