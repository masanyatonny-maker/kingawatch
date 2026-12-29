# KingaWatch

### SSH Threat Detection & Authentication Intelligence

**Turning authentication logs into actionable security intelligence.**

KingaWatch is an open-source cybersecurity project focused on analysing SSH authentication activity and identifying suspicious login behaviour.

It is being engineered as a lightweight security monitoring and detection platform, with a particular focus on the practical workflows used by Security Operations Centre (SOC) analysts.

The project transforms raw authentication log entries into structured security events, analyses those events for suspicious patterns, and generates alerts that can support further investigation.

Rather than simply displaying log data, KingaWatch aims to demonstrate how security telemetry can be collected, interpreted, investigated and turned into useful detection outcomes.

---

## 1. The Security Problem

SSH is widely used to remotely access and administer Linux systems. Because authentication services are exposed to potential attackers, they can become targets for:

- Brute-force password attacks.
- Repeated unauthorised login attempts.
- Attempts to access accounts using invalid usernames.
- Suspicious authentication activity from remote IP addresses.

A system administrator or SOC analyst needs more than a collection of log entries. They need a way to identify patterns that may indicate malicious activity.

**KingaWatch addresses this challenge by building an extensible authentication monitoring and detection engine.**

## 2. How It Works

The current processing pipeline follows five stages:

1. **Log collection** – reads SSH authentication log files.
2. **Event extraction** – identifies recognised authentication events and extracts relevant fields.
3. **Detection** – analyses failed login attempts for brute-force and password-spraying patterns using configurable detection windows.
4. **Alert generation** – produces structured alerts for possible brute-force and password-spraying activity.
5. **Event correlation** – links alerts sharing authentication evidence before storing them.

```mermaid
flowchart TD
    A["SSH Authentication Logs"] --> B["Log Collector"]
    B --> C["Event Parser"]
    C --> D["Structured Authentication Events"]
    D --> E["SSH Threat Detection Engine"]
    E --> F{"Threshold Reached?"}
    F -->|Yes| G["Possible Brute-Force or Password-Spraying Alert"]
    G --> I["Event Correlation"]
    I --> J["Store Related Alerts"]
    F -->|No| H["No Alert Generated"]
```

## 3. Implemented Capabilities

| Component | Capability |
|---|---|
| Log collector | Reads SSH authentication log files |
| Event parser | Extracts timestamps, hostnames, usernames and source IP addresses |
| Event classification | Identifies failed and successful SSH logins |
| Event normalisation | Validates and standardises authentication events |
| Detection engine | Identifies brute-force and password-spraying activity by source IP |
| Risk scoring | Assigns numerical risk scores and severity levels |
| Evidence collection | Collects failed-login events supporting an alert |
| Event correlation | Links related alerts using a shared correlation ID |
| Detection context | Explains triggered rules and suspicious authentication activity |
| Alert storage | Persists alerts in JSON files |
| Alert investigation | Retrieves alerts using unique IDs |
| CLI interface | Supports terminal-based alert investigation |
| Automated tests | Tests the detection and investigation pipeline |

### Detection Rules

#### SSH brute-force detection

Identifies repeated failed SSH login attempts from the same source IP.

- Default threshold: **5 failed login attempts**.
- Default detection window: **5 minutes**.
- Configuration file: `config/rules.json`.
- Timestamps are normalised to UTC.
- Supporting evidence is limited to the detected time window.
- Detection key: source IP address.
- Event type counted: failed SSH login.
- Successful logins: not counted as failed attempts.
- Alert classification: `possible_brute_force`.

#### SSH password-spraying detection

Identifies failed SSH login attempts against multiple distinct usernames from the same source IP.

- Default threshold: **5 distinct usernames**.
- Default detection window: **10 minutes**.
- Configuration file: `config/rules.json`.
- Detection key: source IP address.
- Repeated attempts against the same username do not increase the distinct username count.
- Successful logins are excluded.
- Alert classification: `possible_password_spraying`.
- Risk scoring is based on the number of distinct usernames targeted.

Both rules support configurable thresholds and detection windows.

An alert represents suspicious behaviour requiring investigation. It is not definitive proof of an attack.

### Event Correlation

KingaWatch links alerts generated from overlapping authentication
evidence within the same detection run.

- Related alerts receive a shared `correlation_id`.
- Correlation requires the same source IP and at least one shared event.
- Connected alerts form a single correlation group.
- Original alert types, evidence and risk scores are preserved.
- Unrelated alerts remain independent.

Correlation currently works within a single detection run. It does not
yet link activity across separate runs or multiple log sources.

### Detection Context

KingaWatch enriches generated alerts with a structured detection context to help analysts understand why an alert was raised.

- Identifies the detection rule that triggered the alert.
- Explains the suspicious authentication activity in plain language.
- Includes the source IP, failed attempt count and detection window.
- Includes targeted usernames for password-spraying alerts.
- Preserves the context in persistent JSON alert records.

## 4. Technology Stack

- **Python 3** – event processing and detection logic.
- **Ubuntu Linux (WSL2)** – development and testing environment.
- **Git and GitHub** – version control and project collaboration.
- **SSH authentication logs** – security telemetry.
- **Python unittest** – automated testing.
## 5. Project Structure

```text
kingawatch/
├── config/
│   └── rules.json
├── data/
│   └── sample_auth.log
├── reports/
├── src/
│   └── kingawatch/
│       ├── __init__.py
│       ├── collector.py
│       ├── config_loader.py
│       ├── correlator.py
│       ├── context_builder.py
│       ├── timestamps.py
│       ├── detector.py
│       ├── normalizer.py
│       ├── scorer.py
│       ├── evidence.py
│       ├── storage.py
│       ├── investigator.py
│       ├── cli.py
│       └── main.py
├── tests/
│   ├── test_timestamps.py
│   ├── test_collector.py
│   ├── test_correlator.py
│   ├── test_context_builder.py
│   ├── test_detector.py
│   ├── test_password_spraying.py
│   ├── test_normalizer.py
│   ├── test_scorer.py
│   ├── test_evidence.py
│   ├── test_storage.py
│   ├── test_investigator.py
│   ├── test_cli.py
│   └── test_pipeline.py
├── .gitignore
├── requirements.txt
└── README.md
```

The project separates authentication collection, detection, analysis, storage and investigation into dedicated modules. Automated tests are organised by component.

## 6. Getting Started

### Requirements

- Linux, Ubuntu or WSL2.
- Python 3.
- Git.

### Clone the repository

```bash
git clone https://github.com/masanyatonny-maker/kingawatch.git
cd kingawatch
```

### Run the automated tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The current test suite contains 64 automated tests covering log collection, event parsing, detection, normalisation, risk scoring, evidence collection, event correlation, alert storage, investigation and CLI behaviour.

### Run the current detection pipeline

```bash
PYTHONPATH=src python3 -c 'from kingawatch.collector import collect_events; from kingawatch.main import run_detection; events = collect_events("data/sample_auth.log"); alerts = run_detection(events); print(f"Events collected: {len(events)}"); print(f"Alerts generated: {alerts}")'
```

The supplied sample log currently produces three recognised authentication events and no alerts at the default thresholds.

### Investigate a Saved Alert

KingaWatch provides a command-line interface for retrieving and investigating previously saved alerts.

Run the following command, replacing `YOUR_ALERT_ID` with the actual alert ID:

```bash
PYTHONPATH=src python3 -m kingawatch.cli --alert-id YOUR_ALERT_ID
```

To investigate an alert stored in a different JSON file, specify its path:

```bash
PYTHONPATH=src python3 -m kingawatch.cli --alert-id YOUR_ALERT_ID --filepath data/test_alerts.json
```

The investigation displays the alert timestamp, source IP, failed login count, risk score, severity and supporting evidence.

## 7. Detection Limitations

The current detection engine is intentionally simple. Its limitations include:

- It currently focuses on SSH brute-force and password-spraying authentication patterns.
- It groups attempts by source IP, without considering additional behavioural context.
- It does not currently enrich IP addresses with threat intelligence.
- Correlation is limited to individual detection runs and does not yet link activity across multiple log sources.
- Alerts are stored locally in JSON files; centralised alert management is not yet implemented.

These limitations provide concrete opportunities for improving the detection engine.

## 8. Development Roadmap

KingaWatch is being developed incrementally, with each capability implemented and tested before being considered complete.

**Phase 1 — Authentication Monitoring**
- [x] SSH log collection.
- [x] Authentication event parsing.
- [x] Basic brute-force detection.
- [x] Automated unit tests.

**Phase 2 — Detection Engineering**
- [x] Time-based detection windows.
- [x] Configurable brute-force detection threshold.
- [x] Additional suspicious authentication patterns.
- [x] Improved event normalisation.

**Phase 3 — Threat Analysis**
- [x] Alert severity scoring.
- [x] Evidence collection.
- [x] Event correlation.
- [x] More detailed detection context.

**Phase 4 — SOC Investigation**
- [x] Alert storage.
- [x] Investigation-ready reports.
- [x] Terminal-based analyst interface.
- [x] Alert retrieval by unique ID.

**Phase 5 — Advanced Capabilities**
- Expanded log-source support.
- Additional detection techniques.
- Detection performance evaluation.
- Comprehensive technical documentation.

Roadmap items will be marked as implemented only after they have been developed and tested.

## 9. Engineering Approach

KingaWatch is developed using a practical learning and engineering process:

**Learn → Explore → Practise → Build → Test → Document**

The project emphasises understanding the underlying security concepts, writing maintainable code, validating detection logic, and documenting technical decisions.

The objective is to build a credible demonstration of practical skills in:

- Linux system administration.
- Python programming.
- Network and authentication security.
- Log analysis.
- Detection engineering.
- SOC investigation workflows.
- Software testing and version control.

## 10. Project Status

KingaWatch is an active work in progress.

The authentication log collector, event parser, brute-force and password-spraying detection engines, event normalisation, risk scoring, evidence collection, event correlation, detection context, persistent alert storage and CLI-based investigation are implemented. The project currently has 64 automated tests.

Further capabilities are being developed progressively.

---

**Author:** Ombogo Tonny

**Repository:** https://github.com/masanyatonny-maker/kingawatch

**Project:** KingaWatch — SSH Threat Detection & Authentication Intelligence

### Timestamp handling

KingaWatch normalizes authentication timestamps to UTC before
performing time-based detection and evidence collection.

Traditional syslog timestamps do not include a year or timezone.
KingaWatch currently assumes UTC and uses the current year unless
another year is explicitly provided to the collector.

Automatic year-rollover handling is planned for a future release.
