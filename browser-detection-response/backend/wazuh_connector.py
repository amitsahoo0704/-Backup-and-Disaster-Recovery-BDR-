"""Wazuh connector: send alerts to Wazuh API.

This is a minimal, best-effort implementation that posts alerts to a configured
Wazuh API URL. Configure `BDR_WAZUH_API_URL`, `BDR_WAZUH_API_USER`, `BDR_WAZUH_API_PASSWORD`.
"""
import json
import os
from typing import List, Dict

try:
    import requests
except Exception:
    requests = None

try:
    from .config import WAZUH_API_URL, WAZUH_API_USER, WAZUH_API_PASSWORD
except Exception:
    from config import WAZUH_API_URL, WAZUH_API_USER, WAZUH_API_PASSWORD


def _build_wazuh_payload(incident: Dict) -> Dict:
    # Minimal mapping — Wazuh may expect specific fields; adapt as needed.
    return {
        "rule": {
            "level": 10 if incident.get("risk") == "HIGH" else 5,
            "description": incident.get("reason")
        },
        "agent": {
            "id": incident.get("device", "unknown")
        },
        "data": {
            "incident": incident
        }
    }


def send_alerts(incidents: List[Dict]) -> bool:
    if not WAZUH_API_URL or requests is None:
        return False
    headers = {"Content-Type": "application/json"}
    auth = (WAZUH_API_USER, WAZUH_API_PASSWORD) if WAZUH_API_USER and WAZUH_API_PASSWORD else None
    ok = True
    for inc in incidents:
        payload = _build_wazuh_payload(inc)
        try:
            resp = requests.post(WAZUH_API_URL, json=payload, headers=headers, auth=auth, timeout=10)
            if not (200 <= resp.status_code < 300):
                ok = False
        except Exception:
            ok = False
    return ok
