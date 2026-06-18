from fastapi import FastAPI
import pandas as pd
from pathlib import Path

CSV = Path("data/processed/alerts.csv")

app = FastAPI(title="Brute Force Detector", version="1.0")

@app.get("/alerts")
def alerts(limit: int = 200):
    if not CSV.exists():
        return {"error": "Run pipeline first"}
    df = pd.read_csv(CSV).head(limit)
    return df.to_dict(orient="records")
