import json
from pathlib import Path

INP = Path("data/processed/incidents.jsonl")
OUT_DIR = Path("docs/cases")
OUT_DIR.mkdir(parents=True, exist_ok=True)

def main():
    if not INP.exists():
        raise FileNotFoundError("Run detection first to create incidents.jsonl")

    with INP.open("r", encoding="utf-8") as f:
        for line in f:
            inc = json.loads(line)
            md = []
            md.append(f"# {inc['incident_id']}")
            md.append("")
            md.append("## Summary")
            md.append(
                f"Detected brute-force-related signals for user {inc['user']} from {inc['src_ip']} "
                f"during window {inc['window']} on {inc['host']} ({inc['auth_type']})."
            )
            md.append("")
            md.append("## Triage")
            md.append(f"- Severity: {inc['triage']['severity']}")
            md.append(f"- Confidence: {inc['triage']['confidence']}")
            md.append(f"- Signals: {', '.join(inc['triage']['signals'])}")
            md.append("")
            md.append("## Metrics")
            for k, v in inc["metrics"].items():
                md.append(f"- {k}: {v}")
            md.append("")
            md.append("## Recommended Actions")
            for a in inc["triage"]["recommended_actions"]:
                md.append(f"- {a}")
            (OUT_DIR / f"{inc['incident_id']}.md").write_text("\n".join(md), encoding="utf-8")

if __name__ == "__main__":
    main()
