import json
import os
import re
from typing import Dict, Any
from urllib.parse import urlparse

# Simple DLP rule set for initial pilot. These are heuristic patterns
# to identify sensitive inputs that should not be sent to unsanctioned apps
# or GenAI inputs. This module is intentionally lightweight and meant
# to be extended with organization-specific rules and allowlists.

SENSITIVE_PATTERNS = {
    "password_keyword": re.compile(r"password|passwd|pwd", re.IGNORECASE),
    "ssn_like": re.compile(r"\b\d{3}-?\d{2}-?\d{4}\b"),
    "credit_card_like": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "api_key_like": re.compile(r"(?i)api[_-]?key|secret|token"),
}

# Domains considered GenAI entry points where DLP should be strict
GENAI_DOMAINS = [
    "chat.openai.com",
    "platform.openai.com",
    "chatgpt.com",
    "huggingface.co",
]


# Load sanctioned apps allowlist/denylist from JSON if present
SANCTIONED = {"allowlist": [], "denylist": []}
try:
    BASE = os.path.dirname(os.path.dirname(__file__))
    SANCTION_FILE = os.path.join(BASE, "sanctioned_apps.json")
    if os.path.exists(SANCTION_FILE):
        with open(SANCTION_FILE, "r", encoding="utf-8") as f:
            SANCTIONED.update(json.load(f))
except Exception:
    # best-effort load; if it fails, treat as empty lists
    SANCTIONED = {"allowlist": [], "denylist": []}

# Default actions for matches: WARN (log) or BLOCK (enforce when enabled)
DEFAULT_ACTION = "WARN"


def _match_sensitive_text(text: str):
    matches = []
    if not text:
        return matches
    for name, pattern in SENSITIVE_PATTERNS.items():
        if pattern.search(text):
            matches.append(name)
    return matches


def check_dlp(event: Dict[str, Any]) -> Dict[str, Any]:
    """Check event for DLP rule matches and return detection dict.

    Returns a dict with keys: match (bool), action (WARN|BLOCK), reasons (list).
    """
    reasons = []
    text_candidates = []

    # Inspect obvious fields
    for k in ("page_title", "url", "raw_payload", "page_components", "search_query"):
        v = event.get(k)
        if isinstance(v, dict):
            # flatten dict values
            text_candidates.append(" ".join(map(str, v.values())))
        elif isinstance(v, list):
            text_candidates.append(" ".join(map(str, v)))
        elif v:
            text_candidates.append(str(v))

    # Also inspect event_type-specific telemetry
    telemetry = event.get("telemetry") or {}
    if isinstance(telemetry, dict):
        for val in telemetry.values():
            if isinstance(val, str):
                text_candidates.append(val)

    combined = "\n".join(text_candidates)

    # Pattern matches
    matched = _match_sensitive_text(combined)
    for m in matched:
        reasons.append(f"Sensitive pattern detected: {m}")

    # Resolve domain from URL
    url = event.get("url") or ""
    domain = ""
    try:
        parsed = urlparse(url)
        domain = (parsed.netloc or parsed.path or "").split(":")[0].lower()
    except Exception:
        domain = ""

    # Denylist: always escalate to BLOCK
    for d in SANCTIONED.get("denylist", []):
        if d and domain.endswith(d.lower()):
            reasons.append(f"Destination in denylist: {d}")
            return {"match": True, "action": "BLOCK", "reasons": reasons}

    # If domain is in allowlist, we'll be more permissive (reduce BLOCK->WARN),
    # except for clearly critical matches (ssn/credit-card) which still BLOCK.
    is_allowlisted = any(d and domain.endswith(d.lower()) for d in SANCTIONED.get("allowlist", []))

    # Domain-based rule: if posting data to GenAI domain, mark stricter
    try:
        for d in GENAI_DOMAINS:
            if d in domain:
                reasons.append(f"Data sent to GenAI domain: {d}")
                # escalate to block unless only password keyword
                if "ssn_like" in matched or "credit_card_like" in matched:
                    action = "BLOCK"
                else:
                    action = "WARN"
                # allowlisted GenAI endpoints can be treated as WARN only
                if is_allowlisted and action == "BLOCK":
                    action = "WARN"
                return {"match": True, "action": action, "reasons": reasons}
    except Exception:
        pass

    if matched:
        # If credit-card-like or ssn-like found, prefer BLOCK
        if any(x in ("ssn_like", "credit_card_like") for x in matched):
            action = "BLOCK"
            # allowlist cannot override critical data types
            return {"match": True, "action": action, "reasons": reasons}
        else:
            action = DEFAULT_ACTION
            # If the destination is allowlisted, reduce WARN to ALLOW for non-critical
            if is_allowlisted and action == "WARN":
                action = "ALLOW"
        return {"match": True, "action": action, "reasons": reasons}

    return {"match": False, "action": "ALLOW", "reasons": []}
