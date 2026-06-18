from typing import Any, Dict, List

WEIGHTS = {
    "high_failures_single_user": 3,
    "success_after_failures": 4,
    "password_spraying": 3
}

def score(signals: List[str]) -> Dict[str, Any]:
    s = sum(WEIGHTS.get(x, 1) for x in signals)
    if s >= 6:
        severity = "high"
    elif s >= 3:
        severity = "medium"
    else:
        severity = "low"

    confidence = min(0.95, 0.5 + 0.1 * s)

    next_steps = [
        "Check whether MFA is enabled for impacted accounts",
        "Review sign-in logs for the same source IP across other services",
        "Block, rate-limit, or challenge the source IP if appropriate",
        "Investigate any successful authentications for suspicious post-login activity"
    ]

    return {
        "severity": severity,
        "confidence": round(confidence, 2),
        "signals": signals,
        "recommended_actions": next_steps
    }
