import json
import os
from collections import Counter
import statistics

BEHAVIOR_LOG_PATH = os.path.join(os.path.dirname(__file__), "behavior_log.json")


def load_logs():
    if not os.path.exists(BEHAVIOR_LOG_PATH):
        print("No behavior log found.")
        return []

    with open(BEHAVIOR_LOG_PATH, "r") as f:
        try:
            return json.load(f)
        except:
            print("Log file corrupted.")
            return []


def generate_metrics():

    logs = load_logs()

    if not logs:
        print("No data available.")
        return

    total = len(logs)

    actions = Counter(entry.get("action_taken", "UNKNOWN") for entry in logs)

    blacklisted_count = sum(1 for e in logs if e.get("blacklisted", False))
    override_count = sum(1 for e in logs if e.get("user_override", False))

    base_scores = [e.get("risk_base_score", 0) for e in logs if "risk_base_score" in e]
    final_scores = [e.get("risk_final_score", 0) for e in logs if "risk_final_score" in e]
    anomaly_triggers = sum(1 for e in logs if e.get("risk_anomaly_penalty", 0) > 0)

    print("\n================ SECURITY ENGINE METRICS ================\n")

    print(f"Total URLs analyzed: {total}\n")

    print("Action Distribution:")
    for action, count in actions.items():
        percentage = (count / total) * 100
        print(f"  {action}: {count} ({percentage:.2f}%)")

    print(f"\nBlacklisted Events: {blacklisted_count}")
    print(f"Override Events: {override_count}")

    if base_scores:
        print(f"\nAverage Base Score: {statistics.mean(base_scores):.2f}")

    if final_scores:
        print(f"Average Final Score: {statistics.mean(final_scores):.2f}")

    print(f"\nAnomaly Trigger Count: {anomaly_triggers}")

    # --- Behavioral Proxy Metrics ---

    # Proxy False Positive:
    # If user overrides BLOCK frequently → likely false positives
    block_actions = actions.get("BLOCK", 0)
    if block_actions > 0:
        fp_proxy = (override_count / block_actions) * 100
        print(f"\nEstimated False Positive Proxy: {fp_proxy:.2f}%")

    # Proxy False Negative:
    # If ALLOW has high score (>50) → possible false negatives
    possible_fn = sum(
        1 for e in logs
        if e.get("action_taken") == "ALLOW" and e.get("risk_final_score", 0) > 50
    )

    fn_proxy = (possible_fn / total) * 100
    print(f"Estimated False Negative Proxy: {fn_proxy:.2f}%")

    print("\n==========================================================\n")


if __name__ == "__main__":
    generate_metrics()