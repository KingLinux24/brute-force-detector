import pandas as pd
from pathlib import Path
import json

from src.detection.rules import detect_row
from src.scoring.score import score

INP = Path("data/processed/features.csv")
OUT_CSV = Path("data/processed/alerts.csv")
OUT_JSONL = Path("data/processed/incidents.jsonl")

def main():
    df = pd.read_csv(INP)

    incidents = []
    for _, row in df.iterrows():
        r = row.to_dict()
        signals = detect_row(r)
        if not signals:
            continue

        triage = score(signals)
        incident = {
            "incident_id": f"BF-{abs(hash((r['src_ip'], r['user'], r['window']))) % 10_000_000:07d}",
            "window": r["window"],
            "src_ip": r["src_ip"],
            "user": r["user"],
            "host": r["host"],
            "auth_type": r["auth_type"],
            "geo_country": r.get("geo_country"),
            "metrics": {
                "failures": int(r["failures"]),
                "successes": int(r["successes"]),
                "unique_users": int(r["unique_users"]),
                "failure_rate": float(r["failure_rate"])
            },
            "triage": triage
        }
        incidents.append(incident)

    # Save CSV for quick review
    if incidents:
        out_df = pd.DataFrame([{
            "incident_id": i["incident_id"],
            "window": i["window"],
            "src_ip": i["src_ip"],
            "user": i["user"],
            "severity": i["triage"]["severity"],
            "confidence": i["triage"]["confidence"],
            "signals": ",".join(i["triage"]["signals"]),
            "failures": i["metrics"]["failures"],
            "successes": i["metrics"]["successes"],
            "unique_users": i["metrics"]["unique_users"]
        } for i in incidents])
        OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
        out_df.to_csv(OUT_CSV, index=False)

    # Save JSONL for SOC integrations
    OUT_JSONL.parent.mkdir(parents=True, exist_ok=True)
    with OUT_JSONL.open("w", encoding="utf-8") as f:
        for i in incidents:
            f.write(json.dumps(i) + "\n")

if __name__ == "__main__":
    main()
