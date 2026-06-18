# Brute Force Detector

An AI-assisted, SOC-ready detection system that identifies brute force attacks, credential stuffing, and password spraying from authentication logs. The pipeline ingests JSON Lines auth logs, engineers sliding-window features, applies hybrid rule-based detection, scores severity and confidence, and exports incidents as JSON and Markdown case files — all served through a FastAPI endpoint.

---

## Table of Contents

1. [What Brute Force and Password Spraying Look Like in Logs](#attack-patterns)
2. [Log Schema](#log-schema)
3. [Detection Signals and Thresholds](#detection-signals-and-thresholds)
4. [Severity and Confidence Scoring](#severity-and-confidence-scoring)
5. [Example Incidents](#example-incidents)
6. [Project Structure](#project-structure)
7. [Quickstart](#quickstart)
8. [API Reference](#api-reference)
9. [Limitations and False Positives](#limitations-and-false-positives)
10. [Extending the System](#extending-the-system)

---

## Attack Patterns

### Classic Brute Force
A single source IP hammers one account with repeated failed password attempts in rapid succession. In logs this appears as dozens-to-hundreds of `status: failure` events for the same `(src_ip, user)` pair within a short time window — often followed by a `status: success` event once the correct credential is found or a lock-out bypass occurs.

```
203.0.113.55 → alice @ idp-01  FAIL x 80  (window: 5 min)
203.0.113.55 → alice @ idp-01  SUCCESS     ← high-risk post-failure login
```

### Password Spraying
Instead of many attempts against one account, the attacker tries one or a few common passwords across many accounts from the same IP. Each account sees only a small number of failures — often below per-account lock-out thresholds — but the IP-level signal is clear.

```
192.0.2.77 → alice  FAIL x 6
192.0.2.77 → bob    FAIL x 6
192.0.2.77 → carol  FAIL x 6
192.0.2.77 → dave   FAIL x 6
```

### Credential Stuffing
Automated tools replay large lists of breached username/password pairs across many source IPs or rotating proxies. The failure rate across distinct IPs may look normal per-IP, but aggregate failure volumes against the same host spike sharply.

---

## Log Schema

Logs are stored as **JSON Lines** (`data/raw/auth.jsonl`). Each line is one authentication event.

| Field | Type | Description |
|---|---|---|
| `timestamp` | ISO-8601 string | Event time (UTC, e.g. `2025-06-19T10:32:01Z`) |
| `user` | string | Authenticating username |
| `src_ip` | string | Source IP address |
| `host` | string | Target host or service (e.g. `idp-01`, `vpn-01`) |
| `auth_type` | string | Protocol: `web`, `vpn`, or `ssh` |
| `status` | string | `success` or `failure` |
| `reason` | string (optional) | Failure reason: `bad_password`, `account_locked`, etc. |
| `geo_country` | string (optional) | Two-letter ISO country code |
| `label` | int | Ground-truth label: `0` = normal, `1` = attack (synthetic data only) |

All raw data is **synthetically generated** by `src/data/generate_auth_logs.py` using RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). No real user credentials, PII, or production data are used anywhere in this project.

---

## Detection Signals and Thresholds

Features are aggregated per `(src_ip, user)` pair in **5-minute sliding windows** before rules are applied.

| Signal | Rule | Rationale |
|---|---|---|
| `high_failures_single_user` | `failures ≥ 20` AND `failure_rate > 0.9` | Classic single-account brute force — high volume of failed attempts with almost no successes |
| `success_after_failures` | `failures ≥ 10` AND `successes ≥ 1` | A successful login following many failures indicates a potential account compromise |
| `password_spraying` | `unique_users ≥ 4` AND `failures ≥ 10` (per source IP) | Low-and-slow spray pattern — one IP targeting many accounts to avoid per-account lock-outs |

Thresholds were calibrated against the synthetic dataset and are intentionally conservative to minimize false negatives in a SOC context. See [Limitations](#limitations-and-false-positives) for tuning guidance.

---

## Severity and Confidence Scoring

Each triggered signal carries a weight. The raw score is the sum of weights for all signals present in a window.

| Signal | Weight |
|---|---|
| `high_failures_single_user` | 3 |
| `success_after_failures` | 4 |
| `password_spraying` | 3 |

**Severity mapping:**

| Score | Severity |
|---|---|
| ≥ 6 | `high` |
| 3 – 5 | `medium` |
| < 3 | `low` |

**Confidence** is computed as `min(0.95, 0.50 + 0.10 × score)` — a linear scale anchored at 50% for a single weak signal and capped at 95% to reflect irreducible uncertainty in log-based detection.

Every incident also includes a set of **recommended SOC actions**:

- Verify whether MFA is enabled for impacted accounts
- Review sign-in logs for the same source IP across other services
- Block, rate-limit, or challenge the source IP if appropriate
- Investigate successful authentications for suspicious post-login activity

---

## Example Incidents

After running the full pipeline, Markdown case files are written to `docs/cases/`. Two representative examples from the synthetic dataset:

### BF-636891 — Medium Severity, Brute Force (Single User)

```
Incident : BF-636891
Window   : 2025-06-19T12:10:00
Src IP   : 203.0.113.55  (geo: RU)
User     : alice
Host     : idp-01  (web)
Signals  : high_failures_single_user
Metrics  : failures=45, successes=0, failure_rate=0.98
Severity : medium  |  Confidence: 0.80
```

45 failed web-authentication attempts against a single account from an external IP in a 5-minute window. No successful login in this window yet.

### BF-5403595 — High Severity, Success After Failures

```
Incident : BF-5403595
Window   : 2025-06-19T12:15:00
Src IP   : 203.0.113.55  (geo: RU)
User     : alice
Host     : idp-01  (web)
Signals  : high_failures_single_user, success_after_failures
Metrics  : failures=35, successes=1, failure_rate=0.97
Severity : high  |  Confidence: 0.95
```

The attacker's persistent brute force attempt succeeded. A login was recorded immediately after the failure burst — the highest-priority alert type in this system.

Full case files: [`docs/cases/`](docs/cases/)

---

## Project Structure

```
brute-force-detector/
├── data/
│   ├── raw/                  # auth.jsonl (git-ignored)
│   └── processed/            # features.csv, alerts.csv, incidents.jsonl (git-ignored)
├── docs/
│   └── cases/                # Per-incident Markdown reports
├── src/
│   ├── data/
│   │   └── generate_auth_logs.py   # Synthetic log generator
│   ├── features/
│   │   └── build_features.py       # Sliding-window feature engineering
│   ├── detection/
│   │   ├── rules.py                # Rule-based signal detection
│   │   └── detect.py               # Detection runner + incident export
│   ├── scoring/
│   │   └── score.py                # Severity + confidence scoring
│   ├── utils/
│   │   └── write_cases.py          # Markdown case file writer
│   └── api/
│       └── app.py                  # FastAPI alert server
├── tests/
├── requirements.txt
└── README.md
```

---

## Quickstart

### 1. Clone and set up the environment

```bash
git clone https://github.com/<your-username>/brute-force-detector.git
cd brute-force-detector
python -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -r requirements.txt
```

### 2. Run the full pipeline

```bash
# Generate synthetic auth logs
python -m src.data.generate_auth_logs

# Engineer sliding-window features
python -m src.features.build_features

# Run detection and export incidents
python -m src.detection.detect

# Write per-incident Markdown case files
python -m src.utils.write_cases
```

> **Note:** Always use `python -m src.<module>` (not `python src/...path.py`) from the project root to ensure correct package resolution.

### 3. Start the API

```bash
uvicorn src.api.app:app --reload --port 8000
```

Browse to `http://localhost:8000/docs` for the interactive Swagger UI.

### Outputs

| File | Description |
|---|---|
| `data/processed/features.csv` | Windowed feature matrix |
| `data/processed/alerts.csv` | Flat alert table for quick triage |
| `data/processed/incidents.jsonl` | Full incident records (SOC integration format) |
| `docs/cases/BF-xxxxxxx.md` | Individual Markdown case files |

---

## API Reference

### `GET /alerts`

Returns a list of detected incidents from `alerts.csv`.

**Query parameters:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `limit` | integer | 200 | Maximum number of alerts to return |

**Example response:**

```json
[
  {
    "incident_id": "BF-5403595",
    "window": "2025-06-19T12:15:00",
    "src_ip": "203.0.113.55",
    "user": "alice",
    "severity": "high",
    "confidence": 0.95,
    "signals": "high_failures_single_user,success_after_failures",
    "failures": 35,
    "successes": 1,
    "unique_users": 1
  }
]
```

---

## Limitations and False Positives

This system is a **detection aid**, not a verdict engine. Analysts should treat every alert as a starting point for investigation.

| Scenario | Why it may trigger falsely | Mitigation |
|---|---|---|
| Corporate VPN / NAT gateway | Many users share one IP → spray-like signature | Whitelist known internal IP ranges; use `auth_type` to filter |
| Mis-typed passwords | Burst of failures before user self-corrects | Require `failures ≥ 20` (not 5) before alerting; short windows help |
| Password manager sync | Rapid automated attempts on startup | Correlate with user-agent strings if available |
| Shared testing accounts | Dev/QA loops generate high failure rates | Tag test accounts in schema; exclude from production alerts |
| Geographic roaming | Legitimate user traveling may trigger geo anomalies | Combine with device fingerprint or session token before blocking |

The `success_after_failures` signal has the highest weight because it is the most dangerous pattern, but it also has a meaningful false-positive rate when users fail several times before typing their password correctly. Raising the `failures ≥ 10` threshold reduces this noise.

---

## Extending the System

The modular architecture makes it straightforward to add new detection layers:

- **Geo anomaly detection** — flag logins from countries the user has never authenticated from; add `geo_country` history per user to the feature store
- **Device / user-agent fingerprinting** — parse `User-Agent` headers into features; unexpected client strings alongside failure bursts strengthen confidence
- **Velocity across services** — join logs from multiple hosts; an IP failing on `vpn-01` and `web-01` simultaneously is a stronger spray indicator than either alone
- **ML anomaly scoring** — replace or augment rule weights with an Isolation Forest or autoencoder trained on the `features.csv` columns; the `label` field in synthetic data provides ground truth for supervised baselines
- **Rate-limiting feedback loop** — publish high-severity incidents to a firewall or WAF API (e.g. Cloudflare, AWS WAF) to automate IP challenges in near-real-time
- **SIEM integration** — the `incidents.jsonl` format maps directly to Elastic Common Schema (ECS) or Chronicle UDM with minimal field renaming
- **Streaming ingestion** — replace batch `build_features.py` with a Kafka consumer + Redis sliding-window counter for sub-minute detection latency

---

## ScreenShoot

<img width="1629" height="735" alt="Screenshot 2026-06-19 001519" src="https://github.com/user-attachments/assets/06454fff-1b5f-4fc0-a129-e91f9dc9ede0" />
<img width="1587" height="734" alt="Screenshot 2026-06-19 001537" src="https://github.com/user-attachments/assets/ee15790a-3a18-41a5-a889-33278311387a" />
<img width="1399" height="309" alt="Screenshot 2026-06-19 001557" src="https://github.com/user-attachments/assets/7f58bb8e-4c67-45e9-9b3d-49ea359c3b13" />



