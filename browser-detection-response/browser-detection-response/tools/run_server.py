"""Launcher that sets PYTHONPATH entries and runs the Flask app.

This helps when the repository contains nested copies of the `backend`
folder. It ensures the `app` module is importable and dependent
modules (validator, ai_adapter, etc.) are found.
"""
import sys
import os
import importlib

ROOT = os.path.dirname(os.path.dirname(__file__))
double_backend = os.path.normpath(os.path.join(ROOT, "..", "backend"))
triple_backend = os.path.normpath(os.path.join(ROOT, "backend"))

for p in (triple_backend, double_backend):
    if os.path.isdir(p) and p not in sys.path:
        sys.path.insert(0, p)

app_module = importlib.import_module("app")

if __name__ == "__main__":
    app_module.app.run(host="0.0.0.0", port=5050, debug=False)
