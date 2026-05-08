from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5501
DEFAULT_LOG_PATH = Path(r"C:\Users\Public\BDR\wazuh-browser-events.jsonl")
DEFAULT_ROUTE = "/wazuh-event"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_event(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "integration": "bdr_browser",
        "source": "browser_extension",
        "received_at": now_iso(),
        "event_id": payload.get("event_id", ""),
        "correlation_id": payload.get("correlation_id", ""),
        "incident_id": payload.get("incident_id", ""),
        "event_type": payload.get("event_type", ""),
        "timestamp": payload.get("timestamp", ""),
        "url": payload.get("url", ""),
        "domain": payload.get("domain", ""),
        "device_name": payload.get("device_name", ""),
        "user_name": payload.get("user_name", ""),
        "browser_name": payload.get("browser_name", "Chrome"),
        "extension_version": payload.get("extension_version", ""),
        "risk_level": payload.get("risk_level", payload.get("severity", "UNKNOWN")),
        "severity": payload.get("severity", payload.get("risk_level", "UNKNOWN")),
        "risk_score": payload.get("risk_score", 0),
        "action_taken": payload.get("action_taken", payload.get("action", "")),
        "action_status": payload.get("action_status", ""),
        "reasons": payload.get("reasons", []),
        "file_name": payload.get("file_name", ""),
        "file_hash": payload.get("file_hash", ""),
        "process_name": payload.get("process_name", ""),
        "backend_target": payload.get("backend_target", ""),
        "mirror_target": payload.get("mirror_target", "")
    }


class WazuhBridgeHandler(BaseHTTPRequestHandler):
    log_path: Path
    route: str

    def _json_response(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/":
            self._json_response(404, {"status": "error", "message": "Not found"})
            return

        self._json_response(
            200,
            {
                "status": "running",
                "service": "bdr_wazuh_bridge",
                "log_path": str(self.log_path),
                "route": self.route,
                "time": now_iso()
            }
        )

    def do_POST(self) -> None:  # noqa: N802
        if self.path != self.route:
            self._json_response(404, {"status": "error", "message": "Not found"})
            return

        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length)

        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception as exc:  # pragma: no cover - defensive
            self._json_response(400, {"status": "error", "message": f"Invalid JSON: {exc}"})
            return

        normalized = normalize_event(payload)

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(normalized, ensure_ascii=False) + "\n")

        print(f"[{now_iso()}] WAZUH_BRIDGE {normalized['event_type']} {normalized['severity']} {normalized['url']}")
        self._json_response(200, {"status": "ok", "logged": True, "log_path": str(self.log_path)})

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="Local Wazuh bridge for BDR browser events")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--log-path", default=str(DEFAULT_LOG_PATH))
    parser.add_argument("--route", default=DEFAULT_ROUTE)
    args = parser.parse_args()

    handler = WazuhBridgeHandler
    handler.log_path = Path(args.log_path)
    handler.route = args.route

    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"[{now_iso()}] BDR Wazuh bridge listening on http://{args.host}:{args.port}{args.route}")
    print(f"[{now_iso()}] Writing events to {handler.log_path}")
    server.serve_forever()


if __name__ == "__main__":
    main()
