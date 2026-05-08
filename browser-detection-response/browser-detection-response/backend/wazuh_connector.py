"""Real Wazuh connector for forwarding incidents.

Configuration (environment variables):
- WAZUH_API_URL: full target URL to POST events (required)
- WAZUH_API_KEY: bearer token (optional, preferred)
- WAZUH_USER / WAZUH_PASS: basic auth fallback (optional)
- WAZUH_VERIFY_SSL: '0' to disable SSL verification (optional)

This module exposes `send_alerts(incidents: list[dict]) -> bool`.
"""
from __future__ import annotations

import json
import os
import base64
from typing import Any, Dict, List
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


API_URL = os.environ.get("WAZUH_API_URL")
API_KEY = os.environ.get("WAZUH_API_KEY")
API_USER = os.environ.get("WAZUH_USER")
API_PASS = os.environ.get("WAZUH_PASS")
VERIFY_SSL = os.environ.get("WAZUH_VERIFY_SSL", "1") != "0"
DEBUG = os.environ.get("WAZUH_DEBUG", "0") == "1"


def _build_headers() -> Dict[str, str]:
    headers: Dict[str, str] = {"Content-Type": "application/json"}
    if API_KEY:
        headers["Authorization"] = f"Bearer {API_KEY}"
    elif API_USER and API_PASS:
        token = base64.b64encode(f"{API_USER}:{API_PASS}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    return headers


def _post(url: str, payload: Dict[str, Any]) -> bool:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = _build_headers()
    req = Request(url, data=body, headers=headers, method="POST")
    try:
        resp = urlopen(req, timeout=20)
        resp_body = resp.read()
        if DEBUG:
            try:
                decoded = resp_body.decode("utf-8")
            except Exception:
                decoded = str(resp_body)
            print(f"WAZUH_CONNECTOR POST {url} -> status={getattr(resp, 'status', 'unknown')} body={decoded}")
        return True
    except HTTPError as he:
        try:
            body = he.read().decode("utf-8")
        except Exception:
            body = "<no body>"
        print(f"WAZUH_CONNECTOR HTTPError: {he.code} {he.reason} body={body}")
        return False
    except URLError as ue:
        print(f"WAZUH_CONNECTOR URLError: {ue}")
        return False
    except Exception as exc:
        print(f"WAZUH_CONNECTOR Error: {exc}")
        return False


def send_alerts(incidents: List[Dict[str, Any]]) -> bool:
    """Send incidents to the configured Wazuh API URL.

    Returns True if all POSTs succeeded (or if sent as a batch successfully).
    """
    if not API_URL:
        print("WAZUH_CONNECTOR: WAZUH_API_URL not configured in environment")
        return False

    all_ok = True
    # Build candidate URLs: primary API_URL, manager IP fallback, then localhost
    candidates: List[str] = []
    if API_URL:
        candidates.append(API_URL)
    manager_ip = os.environ.get("WAZUH_MANAGER_IP") or API_USER or None
    if manager_ip and manager_ip not in (None, ""):
        # assume default path/port when manager IP provided
        mgr_url = f"http://{manager_ip}:5501/wazuh-event"
        if mgr_url not in candidates:
            candidates.append(mgr_url)
    # local loopback fallback
    local_url = "http://127.0.0.1:5501/wazuh-event"
    if local_url not in candidates:
        candidates.append(local_url)

    # Try posting as a batch to each candidate URL with a single retry
    batch_payload = {"events": incidents}
    for url in candidates:
        if DEBUG:
            print(f"WAZUH_CONNECTOR DEBUG: attempting batch POST -> {url}")
        try:
            ok = _post(url, batch_payload)
            if ok:
                if DEBUG:
                    print(f"WAZUH_CONNECTOR DEBUG: batch POST succeeded -> {url}")
                return True
        except Exception as e:
            if DEBUG:
                print(f"WAZUH_CONNECTOR DEBUG: batch POST exception {e} -> {url}")

    # If batch failed, try per-incident
    for url in candidates:
        for inc in incidents:
            if DEBUG:
                print(f"WAZUH_CONNECTOR DEBUG: POSTing single incident {inc.get('event_id')} -> {url}")
            ok = _post(url, inc)
            all_ok = all_ok and ok

    return all_ok
