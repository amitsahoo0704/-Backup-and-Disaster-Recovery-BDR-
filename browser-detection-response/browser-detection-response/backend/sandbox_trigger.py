import json
from datetime import datetime, timezone
import os

SANDBOX_LOG = os.path.join(os.path.dirname(__file__), "../logs/sandbox_requests.log")

os.makedirs(os.path.dirname(SANDBOX_LOG), exist_ok=True)

def trigger_sandbox(url, domain, risk_score):

    request = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "sandbox_request",
        "url": url,
        "domain": domain,
        "risk_score": risk_score,
        "source": "BDR"
    }

    with open(SANDBOX_LOG, "a") as f:
        f.write(json.dumps(request) + "\n")