# NIGRAANI

### Continuous API Security & Abuse Detection

NIGRAANI is a runtime API security platform that monitors API traffic,
identifies suspicious behaviour and helps teams investigate potential
abuse. It analyses request patterns across clients and endpoints,
assesses risk, and surfaces security insights.

> **Current scope:** NIGRAANI is being developed and demonstrated using
> a sample API environment. REST API monitoring is the primary
> integration target. Other protocols require protocol-specific adapters
> and validation.

------------------------------------------------------------------------

## See NIGRAANI in Action

Replace these paths with screenshots captured from your running
application. Store the images in `docs/images/`.

### 1. ML Behaviour Analysis

<img width="1000" height="500" alt="image" src="https://github.com/user-attachments/assets/7bb5d061-dd4e-4470-8544-b54783b857f6" />


Analyses observed client behaviour to identify activity that differs
from expected traffic patterns.

### 2. Multidimensional Rate Analysis

<img width="1908" height="901" alt="image" src="https://github.com/user-attachments/assets/8c5f02f1-bb5b-4ced-a1ab-97a781bb4bff" />


Examines request rates across dimensions such as client, IP address and
endpoint to help identify unusual patterns and potential abuse.

### 3. API Traffic Telemetry and LLM Report

<img width="1908" height="895" alt="image" src="https://github.com/user-attachments/assets/4463c2a3-0aa6-4178-9044-a5c558f05ad9" />
<img width="1516" height="887" alt="image" src="https://github.com/user-attachments/assets/5f22c462-27cf-41e8-a830-8271edac78a0" />




Combines API traffic visibility with an LLM-generated investigation
report to explain detected activity and present relevant findings.

------------------------------------------------------------------------

## Key Capabilities

-   **API traffic monitoring:** Collects and analyses request activity
    from an integrated API environment.
-   **Behavioural analysis:** Identifies unusual client activity using
    behavioural signals and anomaly-detection components.
-   **Multidimensional rate analysis:** Examines traffic across clients,
    IPs and endpoints rather than relying only on a single global
    request limit.
-   **Threat detection:** Helps identify suspicious patterns such as
    repeated login failures, request spikes and ID enumeration.
-   **Risk assessment:** Assesses suspicious clients or events to help
    prioritise investigation.
-   **LLM-assisted investigation:** Produces human-readable explanations
    and summaries from detection evidence.
-   **Monitoring and alerts:** Presents traffic and security information
    through the dashboard and configured notification integrations.

Detection coverage and response actions depend on the rules, telemetry
and integrations enabled in the deployment.

## How It Works

1.  **Collect traffic** -- Capture API requests and relevant metadata
    from the monitored application.
2.  **Normalize events** -- Represent request data in a consistent
    format for analysis.
3.  **Analyse behaviour** -- Evaluate traffic using detection rules,
    rate analysis and machine-learning components.
4.  **Assess risk** -- Score or prioritise suspicious activity for
    review.
5.  **Investigate and alert** -- Display findings in the dashboard, with
    LLM-assisted explanations where configured.
6.  **Respond** -- Surface recommended actions. Actual blocking or
    throttling requires an enforcement integration and must be verified
    in the deployment.

## Detection Scenarios

The sample environment can generate normal and suspicious API traffic
for testing. Scenarios to demonstrate include:

-   Repeated login failures / brute-force-like activity
-   Sudden request-rate spikes
-   Endpoint or identifier enumeration
-   Suspicious access to resources belonging to other users (BOLA/IDOR)
-   Unusual client behaviour

Only describe a scenario as implemented once it has been tested
end-to-end in the current version.

## Architecture

``` text
                 Monitored API / Sample API
                            |
                            v
                    Request Collection
                            |
                            v
                    Event Normalization
                            |
                            v
              +-------------+-------------+
              |                           |
              v                           v
       Rule-based Detection        Behavioural / ML
              |                       Analysis
              +-------------+-------------+
                            |
                            v
                      Risk Assessment
                            |
                +-----------+-----------+
                |                       |
                v                       v
          Dashboard & Alerts      LLM Investigation
                |                       |
                +-----------+-----------+
                            |
                            v
                  Response Recommendations
                            |
                            v
              Enforcement Integration (if enabled)
```

## Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | React, Next.js |
| API Traffic Monitoring | FastAPI Middleware, HTTP Request Logging |
| Rule-Based Detection | Python-based Detection Rules |
| Machine Learning | Scikit-learn, Isolation Forest |
| Behavioural Analysis | Client Behaviour Profiling, Anomaly Detection |
| Risk Assessment | Multi-dimensional Risk Scoring |
| AI Investigation | Google Gemini API |
| Monitoring & Metrics | Prometheus, Grafana |
| Notifications | Twilio |
| Testing & Simulation | Python Traffic Simulation Scripts |
| API Testing | Postman |



## Running the Project

The exact setup commands depend on the current repository structure and
environment configuration. Check the current project files before
running the services.

Typical local setup:

``` bash
git clone https://github.com/Vidulaa03/Nigraani.git
cd Nigraani

# Create and activate a virtual environment (Windows Git Bash)
python -m venv .venv
source .venv/Scripts/activate

# Install backend dependencies
pip install -r requirements.txt
```

Start the backend and frontend using the commands documented for their
respective directories. Configure required environment variables
locally; never commit API keys, credentials or secrets.

### Traffic simulation

A normal-traffic simulation command previously used during development
is:

``` bash
python -m simulation.normal_traffic --duration 300 --clients 6
```

Check the current branch and project structure before relying on this
command, as module paths and options may change.

## Evaluation

Evaluate NIGRAANI using controlled normal and attack traffic. Report
measured results rather than estimated or illustrative figures.

Recommended metrics:

-   Total requests processed
-   Detection precision and recall
-   False-positive rate
-   Detection latency
-   Requests successfully throttled or blocked
-   API response-time overhead
-   Per-scenario detection results

Do not treat the number of alerts as the number of confirmed attacks. An
alert indicates that activity matched a signal or rule and may require
investigation.

## Roadmap

-   Expand protocol support through dedicated adapters for GraphQL,
    SOAP, WebSockets and gRPC.
-   Strengthen per-client and per-endpoint behavioural baselines.
-   Add and validate additional detection scenarios.
-   Integrate reliable IP, token or session enforcement with expiry,
    allowlists and audit history.
-   Build an interactive sample environment where users can generate
    normal traffic and attack scenarios and observe detection and
    response.
-   Improve explainable incident reports and evaluation metrics.

## Security Notes

-   Keep API keys and credentials in environment variables.
-   Use synthetic or anonymised data in demonstrations.
-   Apply safeguards before enabling automated blocking in a real
    environment.
-   Ensure enforcement actions are logged, reversible where possible and
    protected by appropriate access controls.

## Disclaimer

NIGRAANI is a developing project intended for API security monitoring,
experimentation and demonstration. Detection results and response
capabilities depend on deployed integrations and configuration. It is
not a substitute for secure API design, authentication, authorisation or
production security controls.
