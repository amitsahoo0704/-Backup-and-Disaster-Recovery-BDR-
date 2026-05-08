"""Replay telemetry JSONL into the local correlator for testing.

Usage:
  python tools/replay_telemetry.py [path/to/telemetry.jsonl]

If telemetry lines are Fernet-encrypted and base64-encoded, set environment
variable BDR_TELEMETRY_KEY or place key in backend/config.py as EDR_TELEMETRY_KEY.
"""
import sys
import os
import json
import base64
import argparse

this_dir = os.path.dirname(__file__)
backend_dir = os.path.abspath(os.path.join(this_dir, "..", "backend"))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

try:
    import config
    import correlator
    import escalator
except Exception as e:
    print("Failed to import backend modules:", e)
    sys.exit(2)

KEY = os.environ.get("BDR_TELEMETRY_KEY") or getattr(config, "ENCRYPTION_KEY", None)
_Fernet = None
if KEY:
    try:
        from cryptography.fernet import Fernet
        _Fernet = Fernet(KEY.encode() if isinstance(KEY, str) else KEY)
    except Exception as e:
        print("cryptography.Fernet not available or key invalid:", e)
        _Fernet = None


def _try_parse_line(line: str):
    line = line.strip()
    if not line:
        return None
    # Try plain JSON
    try:
        return json.loads(line)
    except Exception:
        pass

    # Try base64 decode
    try:
        raw = base64.b64decode(line)
    except Exception:
        raw = None

    if raw is None:
        return None

    # If Fernet available, try decrypt
    if _Fernet is not None:
        try:
            dec = _Fernet.decrypt(raw)
            return json.loads(dec.decode("utf-8"))
        except Exception:
            pass

    # last attempt: treat raw as utf-8 JSON
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def collect_files(path: str, recurse: bool = False):
    """Return list of file paths to read. If path is a dir, collect .jsonl files."""
    if os.path.isdir(path):
        files = []
        for root, dirs, filenames in os.walk(path):
            for fn in sorted(filenames):
                if fn.endswith(".jsonl") or fn.endswith(".log") or fn.endswith(".txt"):
                    files.append(os.path.join(root, fn))
            if not recurse:
                break
        return files
    else:
        return [path]


def main():
    p = argparse.ArgumentParser(description="Replay telemetry into correlator")
    p.add_argument("path", nargs="?", default=None, help="File or directory to read (defaults to config.TELEMETRY_PATH)")
    p.add_argument("--dir", action="store_true", help="Treat path as directory and collect files")
    p.add_argument("--recurse", action="store_true", help="Recurse directories when --dir used")
    p.add_argument("--act", action="store_true", help="Act on incidents (escalate) instead of dry-run")
    p.add_argument("--mode", choices=["file", "edr", "post"], default="file", help="Escalation mode when --act used")
    p.add_argument("--post-url", default=None, help="Override XDR API URL for post mode")
    args = p.parse_args()

    path = args.path or config.TELEMETRY_PATH
    files = collect_files(path, recurse=args.recurse) if args.dir or os.path.isdir(path) else [path]

    events = []
    for fp in files:
        try:
            with open(fp, "r", encoding="utf-8") as f:
                for ln in f:
                    ev = _try_parse_line(ln)
                    if ev:
                        events.append(ev)
        except Exception as e:
            print("Failed to read file:", fp, e)

    print(f"Loaded {len(events)} events from {len(files)} files")
    incidents = correlator.correlate(events)
    print(f"Correlator produced {len(incidents)} incidents")

    if not args.act:
        for inc in incidents:
            print(json.dumps(inc, ensure_ascii=False))
        return

    # act mode
    if args.mode == "file":
        ok = escalator.escalate_to_file(incidents)
        print("escalate_to_file:", ok)
    elif args.mode == "edr":
        ok = escalator.escalate_to_edr(incidents)
        print("escalate_to_edr:", ok)
    elif args.mode == "post":
        url = args.post_url or getattr(config, "XDR_API_URL", None)
        ok = escalator.escalate_post(incidents, url)
        print("escalate_post:", ok)


if __name__ == "__main__":
    main()
