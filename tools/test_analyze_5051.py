import json
import urllib.request

data = {
    "event_type": "url_visit",
    "url": "http://example.com/login?token=abc#frag",
    "password": "secret",
    "user_name": "bob",
    "feature_login_keywords": 1,
    "credential_submission": 1
}

req = urllib.request.Request(
    "http://127.0.0.1:5051/analyze",
    data=json.dumps(data).encode("utf-8"),
    headers={"Content-Type": "application/json"},
)

try:
    resp = urllib.request.urlopen(req, timeout=10)
    print("STATUS:", resp.getcode())
    print(resp.read().decode())
except Exception as e:
    print("ERROR:", e)
