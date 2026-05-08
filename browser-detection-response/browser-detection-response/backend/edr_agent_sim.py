"""Mock EDR agent simulator.

Usage:
  - Runs in-process against the Flask app if `SERVER_URL` is not set.
  - If `SERVER_URL` is set (e.g. http://127.0.0.1:5050), will use HTTP requests.

What it does:
  1. Sends an `/edr/command` to create a command for `agent_id`.
  2. Fetches `/edr/commands`, finds matching PENDING commands for `agent_id`.
  3. Posts `/edr/result` with a simulated execution result.
"""
import os
import json
import time
import uuid
import importlib.util
from pathlib import Path


def run_in_process():
    # Import the app module directly and use test_client
    backend_dir = Path(__file__).parent
    app_path = backend_dir / "app.py"
    spec = importlib.util.spec_from_file_location("bdr_app", str(app_path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    client = mod.app.test_client()

    agent_id = "mock-agent-1"

    # 1) create command
    payload = {
        "event_id": str(uuid.uuid4()),
        "correlation_id": str(uuid.uuid4()),
        "incident_id": "sim-incident-1",
        "command_type": "ISOLATE",
        "target_url": "http://malicious.example/",
        "agent_id": agent_id,
        "priority": "HIGH"
    }
    r = client.post("/edr/command", json=payload)
    print("POST /edr/command ->", r.status_code, r.get_json())

    # 2) fetch commands and simulate agent execution
    r = client.get("/edr/commands")
    print("GET /edr/commands ->", r.status_code)
    data = r.get_json() or {}
    commands = data.get("commands", [])

    for cmd in commands:
        if cmd.get("agent_id") == agent_id and cmd.get("status") == "PENDING":
            cmd_id = cmd.get("command_id")
            print("Simulating execution for command:", cmd_id)
            time.sleep(0.5)
            result = {
                "command_id": cmd_id,
                "status": "COMPLETED",
                "result": "SUCCESS",
                "execution_time": 1.2
            }
            r2 = client.post("/edr/result", json=result)
            print("POST /edr/result ->", r2.status_code, r2.get_json())


def run_over_http(server_url: str):
    import requests

    agent_id = "mock-agent-1"
    payload = {
        "event_id": str(uuid.uuid4()),
        "correlation_id": str(uuid.uuid4()),
        "incident_id": "sim-incident-1",
        "command_type": "ISOLATE",
        "target_url": "http://malicious.example/",
        "agent_id": agent_id,
        "priority": "HIGH"
    }
    r = requests.post(f"{server_url.rstrip('/')}/edr/command", json=payload)
    print("POST /edr/command ->", r.status_code, r.json())

    r = requests.get(f"{server_url.rstrip('/')}/edr/commands")
    print("GET /edr/commands ->", r.status_code)
    commands = r.json().get("commands", [])

    for cmd in commands:
        if cmd.get("agent_id") == agent_id and cmd.get("status") == "PENDING":
            cmd_id = cmd.get("command_id")
            print("Simulating execution for command:", cmd_id)
            time.sleep(0.5)
            result = {
                "command_id": cmd_id,
                "status": "COMPLETED",
                "result": "SUCCESS",
                "execution_time": 1.2
            }
            r2 = requests.post(f"{server_url.rstrip('/')}/edr/result", json=result)
            print("POST /edr/result ->", r2.status_code, r2.json())


if __name__ == "__main__":
    server = os.environ.get("SERVER_URL")
    if server:
        print("Running EDR agent simulator against:", server)
        run_over_http(server)
    else:
        print("Running EDR agent simulator in-process (test client)")
        run_in_process()
