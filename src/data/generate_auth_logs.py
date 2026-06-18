import json
import random
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path("data/raw/auth.jsonl")
OUT.parent.mkdir(parents=True, exist_ok=True)

USERS = ["alice", "bob", "carol", "dave"]
HOSTS = ["idp-01", "vpn-01", "web-01"]
COUNTRIES = ["US", "US", "US", "CA", "DE"]
INT_IPS = ["10.0.1.10", "10.0.1.11"]
EXT_IPS = ["198.51.100.10", "203.0.113.55", "192.0.2.77", "203.0.113.99"]

def ts(base, seconds):
    return (base + timedelta(seconds=seconds)).isoformat() + "Z"

def main():
    base = datetime.utcnow() - timedelta(hours=6)
    rows = []

    # Normal logins
    for i in range(1200):
        rows.append({
            "timestamp": ts(base, i * 10),
            "user": random.choice(USERS),
            "src_ip": random.choice(INT_IPS),
            "host": random.choice(HOSTS),
            "auth_type": random.choice(["web", "vpn"]),
            "status": "success",
            "geo_country": random.choice(COUNTRIES),
            "label": 0
        })

    # Brute force against a single user from one IP
    attacker_ip = "203.0.113.55"
    target_user = "alice"
    for i in range(80):
        rows.append({
            "timestamp": ts(base, 14000 + i * 5),
            "user": target_user,
            "src_ip": attacker_ip,
            "host": "idp-01",
            "auth_type": "web",
            "status": "failure",
            "reason": "bad_password",
            "geo_country": "RU",
            "label": 1
        })

    # Success after failures (high-risk)
    rows.append({
        "timestamp": ts(base, 14500),
        "user": target_user,
        "src_ip": attacker_ip,
        "host": "idp-01",
        "auth_type": "web",
        "status": "success",
        "geo_country": "RU",
        "label": 1
    })

    # Password spraying: many users, few attempts each from same IP
    sprayer_ip = "192.0.2.77"
    for u in USERS:
        for j in range(6):
            rows.append({
                "timestamp": ts(base, 16000 + j * 7),
                "user": u,
                "src_ip": sprayer_ip,
                "host": "vpn-01",
                "auth_type": "vpn",
                "status": "failure",
                "reason": "bad_password",
                "geo_country": "US",
                "label": 1
            })

    random.shuffle(rows)

    with OUT.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")

if __name__ == "__main__":
    main()
