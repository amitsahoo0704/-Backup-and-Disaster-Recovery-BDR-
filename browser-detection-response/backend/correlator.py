"""Simple correlator for BDR: rule engine for demo/testing.

Rules implemented:
- Executable download followed by process creation on same device -> HIGH incident
- Redirect chain length above threshold -> MEDIUM incident
- Rapid multi-domain browsing -> MEDIUM incident

Correlator returns list of incidents with fields: device, risk, reason, confidence, events, timestamp, action
"""
from datetime import datetime, timezone
from typing import List, Dict


def _now_ts():
    return datetime.now(timezone.utc).isoformat()


def correlate(events: List[Dict]) -> List[Dict]:
    incidents = []
    # Index events by device
    by_device = {}
    for ev in events:
        dev = ev.get("device_name") or ev.get("device") or "unknown"
        by_device.setdefault(dev, []).append(ev)

    # Rule A: executable download + process spawn -> HIGH
    for dev, evs in by_device.items():
        has_exec = any(bool(e.get("is_executable_download")) for e in evs)
        has_proc = any(bool(e.get("process_name")) for e in evs)
        if has_exec and has_proc:
            incidents.append({
                "device": dev,
                "risk": "HIGH",
                "reason": "Executable download followed by process execution",
                "confidence": 0.95,
                "events": [e.get("event_id") for e in evs if e.get("event_id")],
                "timestamp": _now_ts(),
                "action": "isolate_or_quarantine"
            })

    # Rule B: redirect chain
    for ev in events:
        rc = ev.get("feature_redirect_count", 0)
        try:
            rcv = int(rc)
        except Exception:
            rcv = 0
        if rcv >= 4:
            incidents.append({
                "device": ev.get("device_name", "unknown"),
                "risk": "MEDIUM",
                "reason": f"Long redirect chain ({rcv}) detected",
                "event_id": ev.get("event_id"),
                "confidence": 0.6,
                "timestamp": _now_ts(),
                "action": "investigate"
            })

    # Rule C: rapid multi-domain browsing (many unique domains in short sample)
    for dev, evs in by_device.items():
        domains = [e.get("domain") for e in evs if e.get("domain")]
        unique = set(domains)
        if len(evs) >= 5 and len(unique) >= 4:
            incidents.append({
                "device": dev,
                "risk": "MEDIUM",
                "reason": f"Rapid multi-domain browsing: {len(unique)} domains across {len(evs)} events",
                "confidence": 0.55,
                "events": [e.get("event_id") for e in evs if e.get("event_id")],
                "timestamp": _now_ts(),
                "action": "monitor"
            })

    return incidents
