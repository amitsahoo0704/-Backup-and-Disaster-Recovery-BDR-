"""Launcher that sets PYTHONPATH entries and runs the Flask app.

This mirrors the other launcher but sits in the inner `tools` folder
so it can be executed from the nested project layout used here.
"""
import sys
import os
import importlib

ROOT = os.path.dirname(os.path.dirname(__file__))
double_backend = os.path.normpath(os.path.join(ROOT, "backend"))
triple_backend = os.path.normpath(os.path.join(ROOT, "..", "browser-detection-response", "backend"))

for p in (triple_backend, double_backend):
    if os.path.isdir(p) and p not in sys.path:
        sys.path.insert(0, p)

app_module = importlib.import_module("app")

if __name__ == "__main__":
    app_module.app.run(host="0.0.0.0", port=5050, debug=False)
