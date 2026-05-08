import json
import os
import math
from datetime import datetime

TRUST_DB_PATH = os.path.join(os.path.dirname(__file__), "trust_db.json")

# =====================================================
# INITIALIZE DOMAIN ENTRY
# =====================================================
def initialize_domain():
    return {
        "visits": 0,
        "average_risk": 0,
        "blocked_count": 0,
        "override_count": 0,
        "trust_score": 50,
        "blacklisted": False,
        "last_seen": ""
    }

# =====================================================
# CHECK IF DOMAIN IS BLACKLISTED
# =====================================================
def is_blacklisted(domain):
    if os.path.exists(TRUST_DB_PATH):
        with open(TRUST_DB_PATH, "r") as f:
            try:
                db = json.load(f)
                if domain in db:
                    return db[domain].get("blacklisted", False)
            except:
                pass
    return False

# =====================================================
# UPDATE TRUST MODEL
# =====================================================
def update_trust_db(domain, risk_score, action, user_override=False):

    if os.path.exists(TRUST_DB_PATH):
        with open(TRUST_DB_PATH, "r") as f:
            try:
                db = json.load(f)
            except:
                db = {}
    else:
        db = {}

    if domain not in db:
        db[domain] = initialize_domain()

    entry = db[domain]

    # Update visit count
    entry["visits"] += 1

    # Update average risk
    entry["average_risk"] = (
        (entry["average_risk"] * (entry["visits"] - 1) + risk_score)
        / entry["visits"]
    )

    # Update behavioral counters
    if action == "BLOCK":
        entry["blocked_count"] += 1

    if user_override:
        entry["override_count"] += 1

    # Trust calculation
    visit_factor = math.log(entry["visits"] + 1) * 10
    risk_factor = 100 - entry["average_risk"]
    penalty = (entry["blocked_count"] * 8) + (entry["override_count"] * 5)

    trust_score = (0.4 * visit_factor) + (0.5 * risk_factor) - penalty
    trust_score = max(0, min(100, trust_score))

    entry["trust_score"] = round(trust_score, 2)

    # 🔥 AUTO BLACKLIST CONDITION
    if entry["blocked_count"] >= 3 or entry["trust_score"] <= 15:
        entry["blacklisted"] = True

    entry["last_seen"] = datetime.now().strftime("%Y-%m-%d")

    with open(TRUST_DB_PATH, "w") as f:
        json.dump(db, f, indent=4)

    return entry["trust_score"]