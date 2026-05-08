import json
import os
from typing import Dict

try:
    from .config import EDR_COMMANDS_PATH
except Exception:
    # fallback when executed as script or tests run from backend dir
    from config import EDR_COMMANDS_PATH


def load_commands() -> Dict[str, dict]:
    try:
        p = os.path.abspath(EDR_COMMANDS_PATH)
        if os.path.exists(p):
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def save_commands(commands: Dict[str, dict]):
    try:
        p = os.path.abspath(EDR_COMMANDS_PATH)
        d = os.path.dirname(p)
        if d and not os.path.isdir(d):
            try:
                os.makedirs(d, exist_ok=True)
            except Exception:
                pass
        with open(p, "w", encoding="utf-8") as f:
            json.dump(commands, f, ensure_ascii=False, indent=2)
        return True
    except Exception:
        return False
