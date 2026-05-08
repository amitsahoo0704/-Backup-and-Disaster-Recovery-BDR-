#!/usr/bin/env python3
"""Forward each JSONL line from models/batch_results.jsonl to a local Wazuh bridge.

Usage: python forward_to_wazuh_local.py --url http://127.0.0.1:5501/wazuh-event
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Tuple
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


def find_batch_file() -> Path:
    repo_wazuh = Path(__file__).resolve().parent
    # Try a few likely locations for models/batch_results.jsonl by walking up
    for i in range(1, 6):
        try_root = repo_wazuh.parents[i] if i < len(repo_wazuh.parents) else None
        if not try_root:
            continue
        candidate = try_root / "models" / "batch_results.jsonl"
        if candidate.exists():
            return candidate

    # Fallback: look in workspace-relative common location
    fallback = Path("browser-detection-response") / "models" / "batch_results.jsonl"
    if fallback.exists():
        return fallback

    # Last resort: return the first candidate (may not exist) so caller can error
    return repo_wazuh.parents[2] / "models" / "batch_results.jsonl"


def post_json(url: str, obj: dict) -> Tuple[bool, str]:
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    req = Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        resp = urlopen(req, timeout=15)
        body = resp.read().decode("utf-8", errors="replace")
        return True, body
    except HTTPError as he:
        return False, f"HTTPError {he.code}: {he.reason}"
    except URLError as ue:
        return False, f"URLError: {ue}"
    except Exception as exc:
        return False, f"Error: {exc}"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:5501/wazuh-event")
    args = parser.parse_args()

    batch_file = find_batch_file()
    if not batch_file.exists():
        print(f"Batch file not found: {batch_file}")
        raise SystemExit(1)

    sent = 0
    failed = 0
    with batch_file.open("r", encoding="utf-8") as fh:
        for i, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception as exc:
                print(f"Line {i}: invalid JSON: {exc}")
                failed += 1
                continue

            ok, resp = post_json(args.url, obj)
            if ok:
                sent += 1
                print(f"Line {i}: sent -> {resp}")
            else:
                failed += 1
                print(f"Line {i}: failed -> {resp}")

    print(f"Forwarding complete. sent={sent} failed={failed} total={sent+failed}")


if __name__ == "__main__":
    main()
