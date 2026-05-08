"""Telemetry validator for BDR.

Provides `validate_event(event)` returning (True, None) or (False, error_message).
Uses `jsonschema` when available and performs a small custom check for browser event types.
"""
import os
import json
from typing import Tuple

try:
    from jsonschema import validate, ValidationError
    _HAS_JSONSCHEMA = True
except Exception:
    _HAS_JSONSCHEMA = False

try:
    from .schemas.telemetry_schema import __loader__  # type: ignore
except Exception:
    pass

_SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schemas", "telemetry_schema.json")
_SCHEMA = None
try:
    with open(_SCHEMA_PATH, "r", encoding="utf-8") as f:
        _SCHEMA = json.load(f)
except Exception:
    _SCHEMA = None

_BROWSER_EVENT_TYPES = {"url_visit", "search", "file_download", "suspicious_domain", "tamper", "file_execution"}


def validate_event(event: dict) -> Tuple[bool, str]:
    if not isinstance(event, dict):
        return False, "event must be a JSON object"

    if "event_type" not in event or not isinstance(event.get("event_type"), str):
        return False, "missing or invalid 'event_type'"

    # If schema available and jsonschema installed, validate
    if _SCHEMA is not None and _HAS_JSONSCHEMA:
        try:
            validate(instance=event, schema=_SCHEMA)
        except ValidationError as e:
            return False, f"schema validation error: {e.message}"

    # Additional rule: if this is a browser event type, require url
    et = event.get("event_type")
    if et in _BROWSER_EVENT_TYPES:
        url = event.get("url") or event.get("target_host") or event.get("domain")
        if not url:
            return False, f"event_type {et} requires a 'url' or target host/domain"

    return True, None
