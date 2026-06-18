from typing import Dict, Any, List

def detect_row(r: Dict[str, Any]) -> List[str]:
    signals = []

    # Classic brute force against one account
    if r["failures"] >= 20 and r["failure_rate"] > 0.9:
        signals.append("high_failures_single_user")

    # Success after many failures
    if r["failures"] >= 10 and r["successes"] >= 1:
        signals.append("success_after_failures")

    # Password spraying: many users from same IP
    if r["unique_users"] >= 4 and r["failures"] >= 10:
        signals.append("password_spraying")

    return signals
