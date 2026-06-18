import json
import pandas as pd
from pathlib import Path

INP = Path("data/raw/auth.jsonl")
OUT = Path("data/processed/features.csv")
OUT.parent.mkdir(parents=True, exist_ok=True)

def main():
    rows = []
    with INP.open("r", encoding="utf-8") as f:
        for line in f:
            rows.append(json.loads(line))

    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["window"] = df["timestamp"].dt.floor("5min")

    df["is_fail"] = (df["status"] == "failure").astype(int)
    df["is_success"] = (df["status"] == "success").astype(int)

    # Per (src_ip, user) window
    grouped = df.groupby(["src_ip", "user", "window"]).agg(
        failures=("is_fail", "sum"),
        successes=("is_success", "sum"),
        auth_type=("auth_type", "first"),
        host=("host", "first"),
        geo_country=("geo_country", "first"),
        label=("label", "max")
    ).reset_index()

    grouped["failure_rate"] = grouped["failures"] / (grouped["failures"] + grouped["successes"] + 1)

    # Spray indicator: unique users per IP per window
    spray = df.groupby(["src_ip", "window"])["user"].nunique().reset_index(name="unique_users")
    grouped = grouped.merge(spray, on=["src_ip", "window"], how="left")

    grouped.to_csv(OUT, index=False)

if __name__ == "__main__":
    main()
