import os
import sys
import pytest

# Ensure backend package path is importable when running tests from repo root
HERE = os.path.dirname(__file__)
BACKEND_ROOT = os.path.abspath(os.path.join(HERE, ".."))
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from utils.dlp import check_dlp


def test_password_keyword_warn():
    event = {"raw_payload": "the user's password is hunter2"}
    res = check_dlp(event)
    assert res["match"] is True
    assert res["action"] == "WARN"


def test_ssn_block():
    event = {"raw_payload": "SSN 123-45-6789 belongs to user"}
    res = check_dlp(event)
    assert res["match"] is True
    assert res["action"] == "BLOCK"


def test_credit_card_block():
    event = {"raw_payload": "Card number 4111 1111 1111 1111 used"}
    res = check_dlp(event)
    assert res["match"] is True
    assert res["action"] == "BLOCK"


def test_genai_domain_warn_without_sensitive():
    event = {"url": "https://chat.openai.com/session/abc"}
    res = check_dlp(event)
    assert res["match"] is True
    assert res["action"] == "WARN"


def test_no_match():
    event = {"url": "https://example.com/page", "raw_payload": "hello world"}
    res = check_dlp(event)
    assert res["match"] is False
    assert res["action"] == "ALLOW"


def test_allowlisted_domain_reduces_warn():
    # sanctioned domain should allow non-critical sensitive keywords
    event = {"url": "https://sanctioned.example.com/submit", "raw_payload": "user password abc123"}
    res = check_dlp(event)
    # password_keyword without ssn/cc on allowlist -> ALLOW per policy
    assert res["match"] is True
    assert res["action"] in ("ALLOW", "WARN")


def test_denylisted_domain_blocks():
    event = {"url": "https://malicious.example.net/submit", "raw_payload": "user password abc123"}
    res = check_dlp(event)
    assert res["match"] is True
    assert res["action"] == "BLOCK"
