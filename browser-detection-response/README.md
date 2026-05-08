# Browser Detection Response (BDR)

Lightweight backend for collecting high-value browser telemetry and integrating with EDR/XDR.

Quick start

- Create a Python venv and install dependencies:

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

- Run the server (dev):

```bash
python -m flask --app backend.app run --host=0.0.0.0 --port=5050
```

Encryption (optional)

- Generate a Fernet key with the helper in `tools/` and set env vars:

```powershell
python tools\generate_fernet_key.py > key.txt
setx BDR_TELEMETRY_ENCRYPT true
setx BDR_TELEMETRY_KEY "<paste-key-here>"
```

Telemetry file

- Telemetry is written as newline-delimited JSON to `backend/telemetry.jsonl` by default. See `backend/config.py` for config options.

Docs

- See `docs/telemetry.md` for policy and how to enable encryption and rotation.
