"""Backend config for local test runs.

This file sets `TELEMETRY_PATH` used by `telemetry/watcher.py`.
"""
import os

BASE_DIR = os.path.dirname(__file__)
TELEMETRY_PATH = os.path.join(BASE_DIR, "test_telemetry_for_wazuh.jsonl")
