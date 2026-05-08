## Telemetry collection and privacy

This project writes high-value browser telemetry as newline-delimited JSON (JSONL). Key points:

- Location: `backend/telemetry.jsonl` (configurable via `BDR_TELEMETRY_PATH` or `backend/config.py`).
- Sensitive fields listed in `REDACT_FIELDS` are masked (`REDACTED`) before write.
- URLs are stored with query and fragment removed to reduce PII.
- Rotation: file rotates when larger than `TELEMETRY_MAX_BYTES` and keeps `TELEMETRY_ROTATE_COUNT` rotated files.
- Optional encryption: enable `BDR_TELEMETRY_ENCRYPT=true` and provide a Fernet key in `BDR_TELEMETRY_KEY`.

Encryption note:
- The helper `tools/generate_fernet_key.py` can create a new key. Keep the key safe — losing it means telemetry cannot be decrypted.

Retention & policy:
- Configure `LOG_RETENTION_DAYS` and ensure file system permissions restrict access to telemetry files.
