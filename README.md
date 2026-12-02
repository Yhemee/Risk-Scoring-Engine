
# Risk-Scoring-Engine

A proof-of-concept contextual risk-scoring engine for risk-based identity and access management in hybrid cloud environments. It takes an access request, evaluates five risk factors (user role, device posture, location, time of access, recent authentication behaviour) and returns one of three decisions: **PERMIT**, **STEP-UP MFA REQUIRED** or **DENY**.

Built as the prototype for the research project *A Governance and Risk-Based Approach to Identity and Access Management in Hybrid Cloud Environments* (University of Sunderland, MSc Computer Science with Cybersecurity). It implements the risk-based authentication domain of the proposed five-domain governance framework.

> **Research prototype only.** It uses synthetic data, runs in an isolated environment and is not production-ready.

## How it works

Each factor adds points to a risk score. The score is compared with two thresholds, and an override rule can force a decision.

| Score | Decision |
|---|---|
| below 30 | PERMIT |
| 30 to 59 | STEP-UP MFA REQUIRED |
| 60 or above | DENY |

**Hard rules that override the score:**
- 5 or more failed attempts: DENY (suspected brute force)
- Privileged role on a non-compliant device: DENY
- Privileged role from a high-risk location: DENY
- Privileged role with any lower score: STEP-UP (privileged access always requires MFA)

Every response includes the score and the reasons behind the decision, so each decision can be explained to an auditor.

## Project structure

| File | Purpose |
|---|---|
| `risk_engine.py` | Scoring logic and decision rules |
| `app.py` | Flask API: access decisions, MFA verification, audit log |
| `test_risk_engine.py` | 30 test cases across 5 risk profiles, plus unit tests |
| `Dockerfile` | Container image for an isolated test environment |
| `requirements.txt` | Dependencies (Flask, PyOTP) |

## Setup

Requires Python 3.12 or later.

```bash
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS / Linux
pip install -r requirements.txt
```

## Run the tests

```bash
python test_risk_engine.py
```

Prints the result of each of the 30 test cases (expected vs actual decision) and the overall accuracy. The success criterion was at least 27 of 30 correct (90%). The latest run gave **30/30 (100%)**.

The five risk profiles are routine access, raised privilege, abnormal location, brute force, and out-of-hours privileged access (six cases each). The expected decisions were written from the policy before testing.

## Run the API

```bash
python app.py
```

The server listens on `127.0.0.1:5000` by default. Set the `APP_HOST` environment variable to change this (the Docker image sets it to `0.0.0.0`).

### Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/access` | Evaluate an access request |
| POST | `/mfa/verify` | Verify a TOTP code after a step-up decision |
| GET | `/audit` | Show the latest audit entries (50 most recent) |

### Example: access request

PowerShell:

```powershell
$body = @{user_id="alice"; user_role="standard"; device_posture="compliant"; location="usual"; access_time="2026-10-06T10:00:00"; failed_attempts=0} | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:5000/access -Method Post -ContentType "application/json" -Body $body | ConvertTo-Json
```

curl:

```bash
curl -X POST http://127.0.0.1:5000/access -H "Content-Type: application/json" \
  -d '{"user_id":"alice","user_role":"standard","device_posture":"compliant","location":"usual","access_time":"2026-10-06T10:00:00","failed_attempts":0}'
```

Response:

```json
{"decision": "PERMIT", "reasons": ["no risk indicators"], "score": 0}
```

Fields: `user_id`, `user_role` (for example `standard` or `elevated`), `device_posture` (for example `compliant` or `unmanaged`), `location` (for example `usual` or `high_risk`), `access_time` (ISO 8601) and `failed_attempts` (integer). [CHECK: list every accepted value from `risk_engine.py`]

### Step-up MFA

A STEP-UP decision also returns an `mfa_provisioning_uri` for a TOTP authenticator. Submit the 6-digit code to `/mfa/verify`:

```json
{"user_id": "bob", "code": "123456"}
```

A valid code returns `{"decision": "PERMIT"}` (HTTP 200). An invalid code returns `{"decision": "DENY"}` (HTTP 401).

## Run with Docker

```bash
docker build -t risk-engine .
docker run -p 127.0.0.1:5000:5000 risk-engine
```

Mapping the port to `127.0.0.1` keeps the service reachable only from the local machine. To run the tests inside the container:

```bash
docker run --rm risk-engine python test_risk_engine.py
```

## Audit log

Each decision is recorded in a local SQLite database (`audit.db`): timestamp, event, user, inputs, score, decision and reasons. MFA codes are never stored, only whether a code was supplied. The database is created at first run and excluded from the repository.

## Limitations

- A proof of concept evaluated with synthetic data. The 100% result shows the engine matches its intended policy, not real-world accuracy.
- Test cases were designed by the researcher, so the results should not be generalised.
- TOTP secrets are held in memory and are lost on restart. A real deployment would need secure persistent storage.
- Flask's built-in server is for development only. Production use would need a WSGI server such as Gunicorn, TLS and authentication on the API.
- No integration with real identity providers (for example Microsoft Entra ID or Active Directory).

## Ethics and data protection

The prototype uses synthetic data only. It processes no real credentials or personal data and has no connection to live systems.

## References

- Rose, S. et al. (2020) *Zero Trust Architecture*. NIST SP 800-207.
- ISO/IEC 27001:2022 *Information Security Management Systems*.
- NIST Cybersecurity Framework 2.0.
