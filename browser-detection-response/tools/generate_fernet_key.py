"""Generate a Fernet key for BDR telemetry encryption.

Usage:
  python tools/generate_fernet_key.py

Outputs a base64 key suitable for `BDR_TELEMETRY_KEY`.
"""
try:
    from cryptography.fernet import Fernet
except Exception:
    print("cryptography not installed. Install with: pip install cryptography")
    raise

def main():
    key = Fernet.generate_key()
    # Print to stdout so caller can capture it
    print(key.decode())

if __name__ == "__main__":
    main()
