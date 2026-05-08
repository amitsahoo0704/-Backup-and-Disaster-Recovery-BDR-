from __future__ import annotations

import argparse
import ssl
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin
from urllib.request import Request, urlopen


DEFAULT_BDR_URL = "http://127.0.0.1:5050/monkey/event"
DEFAULT_STATE_PATH = Path(__file__).with_name("infection_monkey_bridge_state.json")
DEFAULT_POLL_INTERVAL = 10


def safe_print(*args: Any) -> None:
    try:
        print(*args)
    except Exception:
        pass


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"forwarded_ids": [], "file_offsets": {}}

    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"forwarded_ids": [], "file_offsets": {}}


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.write_text(json.dumps(state, indent=2), encoding="utf-8")


def normalize_text(value: Any) -> str:
    return str(value or "").strip()


def event_fingerprint(event: dict[str, Any]) -> str:
    raw_key = json.dumps(event, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def map_monkey_event_type(event: dict[str, Any]) -> str:
    candidates = " ".join(
        normalize_text(event.get(key))
        for key in [
            "event_type",
            "type",
            "name",
            "title",
            "attack",
            "module",
            "technique",
            "description",
            "message",
        ]
    ).lower()

    mappings = [
        (("smb scan", "smb_scanner", "tcp 445", "port 445"), "smb_scan"),
        (("network scan", "port scan", "ping sweep", "scan"), "network_scan"),
        (("brute force", "credential stuffing", "password spray"), "brute_force"),
        (("lateral movement", "lateral_move"), "lateral_movement"),
        (("hadoop", "yarn"), "hadoop_yarn_exploiter"),
        (("log4shell", "log4j", "jndi", "ldap://", "rmi://"), "log4shell_exploiter"),
        (("mssql", "sql server", "xp_cmdshell"), "mssql_exploiter"),
        (("powershell", "empire", "covenant"), "powershell_exploiter"),
        (("rdp", "bluekeep", "3389"), "rdp_exploiter"),
        (("smb exploit", "eternalblue", "ms17-010", "smb relay"), "smb_exploiter"),
        (("snmp", "community string"), "snmp_exploiter"),
        (("ssh", "22/tcp"), "ssh_exploiter"),
        (("wmi", "wmic"), "wmi_exploiter"),
        (("zerologon", "cve-2020-1472", "netlogon"), "zerologon_exploiter"),
    ]

    for needles, mapped_event_type in mappings:
        if any(needle in candidates for needle in needles):
            return mapped_event_type

    raw_type = normalize_text(event.get("event_type") or event.get("type")).lower()
    return raw_type or "infection_monkey_event"


def extract_target_host(event: dict[str, Any]) -> str:
    for key in ["target_host", "target_ip", "machine", "hostname", "host", "dst_addr", "ip_address", "ip"]:
        value = normalize_text(event.get(key))
        if value:
            return value
    return ""


def extract_port(event: dict[str, Any]) -> int | None:
    for key in ["port", "dst_port", "target_port"]:
        value = event.get(key)
        if value in (None, ""):
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            continue
    return None


def build_reasons(event: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    for key in ["description", "message", "module", "technique", "attack"]:
        value = normalize_text(event.get(key))
        if value:
            reasons.append(f"Monkey: {value}")
    return reasons


def build_bdr_payload(event: dict[str, Any]) -> dict[str, Any]:
    target_host = extract_target_host(event)
    port = extract_port(event)
    return {
        "event_type": map_monkey_event_type(event),
        "target_ip": target_host,
        "target_host": normalize_text(event.get("target_host") or event.get("host")),
        "source_ip": normalize_text(event.get("source_ip") or event.get("src_addr")),
        "port": port,
        "device_name": normalize_text(event.get("monkey") or event.get("agent") or "infection-monkey"),
        "user_name": normalize_text(event.get("username") or "infection-monkey"),
        "browser_name": "backend",
        "extension_version": "monkey-bridge",
        "source": "InfectionMonkey",
        "agent_type": "backend_attacker",
        "incident_id": normalize_text(event.get("guid") or event.get("id")),
        "process_name": normalize_text(event.get("process_name") or event.get("module")),
        "action_status": "forwarded_from_monkey",
        "reasons": build_reasons(event),
        "raw_monkey_event": event,
    }


SSL_CONTEXT: ssl.SSLContext | None = None


def post_json(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    request = Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    if SSL_CONTEXT is not None:
        with urlopen(request, timeout=10, context=SSL_CONTEXT) as response:
            body = response.read().decode("utf-8")
            return json.loads(body) if body else {}
    else:
        with urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8")
            return json.loads(body) if body else {}


def fetch_json(url: str) -> Any:
    request = Request(url, headers={"Accept": "application/json"})
    if SSL_CONTEXT is not None:
        with urlopen(request, timeout=10, context=SSL_CONTEXT) as response:
            body = response.read().decode("utf-8")
    else:
        with urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8")

    if not body:
        return None

    try:
        return json.loads(body)
    except json.JSONDecodeError:
        safe_print(f"[MonkeyBridge] Warning: non-JSON response from {url}: {body[:1000]!r}")
        raise


def iter_file_events(path: Path, state: dict[str, Any]) -> list[dict[str, Any]]:
    path_key = str(path.resolve())
    offset = int(state["file_offsets"].get(path_key, 0))
    events: list[dict[str, Any]] = []

    with path.open("r", encoding="utf-8") as handle:
        handle.seek(offset)
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                events.append(parsed)
        state["file_offsets"][path_key] = handle.tell()

    return events


def iter_http_events(url: str) -> list[dict[str, Any]]:
    payload = fetch_json(url)
    if isinstance(payload, dict):
        for key in ["events", "items", "results"]:
            if isinstance(payload.get(key), list):
                return [item for item in payload[key] if isinstance(item, dict)]
        return [payload]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def forward_events(events: list[dict[str, Any]], bdr_url: str, state: dict[str, Any]) -> int:
    forwarded = 0
    known_ids = set(state.get("forwarded_ids", []))

    for event in events:
        fingerprint = normalize_text(event.get("id") or event.get("guid") or event.get("event_id")) or event_fingerprint(event)
        if fingerprint in known_ids:
            continue

        payload = build_bdr_payload(event)
        response = post_json(bdr_url, payload)
        forwarded += 1
        known_ids.add(fingerprint)
        safe_print(f"[MonkeyBridge] Forwarded {payload['event_type']} -> {response.get('risk_level', response.get('status', 'unknown'))}")

    state["forwarded_ids"] = list(known_ids)[-5000:]
    return forwarded


def run_file_mode(path: Path, bdr_url: str, state_path: Path, poll_interval: int) -> None:
    state = load_state(state_path)
    safe_print(f"[MonkeyBridge] Watching file: {path}")
    safe_print(f"[MonkeyBridge] Forwarding to: {bdr_url}")

    while True:
        if path.exists():
            events = iter_file_events(path, state)
            if events:
                forward_events(events, bdr_url, state)
                save_state(state_path, state)
        time.sleep(poll_interval)


def run_http_mode(url: str, bdr_url: str, state_path: Path, poll_interval: int) -> None:
    state = load_state(state_path)
    safe_print(f"[MonkeyBridge] Polling API: {url}")
    safe_print(f"[MonkeyBridge] Forwarding to: {bdr_url}")

    while True:
        try:
            events = iter_http_events(url)
            if events:
                forward_events(events, bdr_url, state)
                save_state(state_path, state)
        except HTTPError as exc:
            safe_print(f"[MonkeyBridge] HTTP error: {exc}")
        except URLError as exc:
            safe_print(f"[MonkeyBridge] Network error: {exc}")
        except Exception as exc:
            safe_print(f"[MonkeyBridge] Unexpected error: {exc}")
        time.sleep(poll_interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="Forward Infection Monkey attack events into BDR automatically.")
    parser.add_argument("--mode", choices=["file", "http"], required=True)
    parser.add_argument("--source", required=True, help="JSONL file path or HTTP endpoint that returns Monkey events.")
    parser.add_argument("--bdr-url", default=os.environ.get("BDR_MONKEY_URL", DEFAULT_BDR_URL))
    parser.add_argument("--state-path", default=str(DEFAULT_STATE_PATH))
    parser.add_argument("--poll-interval", type=int, default=DEFAULT_POLL_INTERVAL)
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification (use only for testing).")
    args = parser.parse_args()

    state_path = Path(args.state_path)
    global SSL_CONTEXT
    if args.insecure:
        try:
            SSL_CONTEXT = ssl._create_unverified_context()
        except Exception:
            SSL_CONTEXT = None
    if args.mode == "file":
        run_file_mode(Path(args.source), args.bdr_url, state_path, args.poll_interval)
    else:
        run_http_mode(args.source, args.bdr_url, state_path, args.poll_interval)


if __name__ == "__main__":
    main()
