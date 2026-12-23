# TraceBack — Digital Forensics & Post-Incident Analysis Platform

TraceBack is a **rule-based Digital Forensics and Incident Response (DFIR)** platform for post-incident log analysis, event normalization, deterministic threat detection, cross-source correlation, chronological timeline reconstruction, and evidence-backed reporting.

> **Scope:** TraceBack is a defensive post-incident forensic investigation tool, not a real-time monitoring agent. The MVP is 100% deterministic and rule-based.

---

## Project Architecture

```text
├── app.py                        # Dark-themed Streamlit investigation dashboard
├── requirements.txt              # Python dependencies
├── .streamlit/config.toml        # Streamlit dark theme & upload size config
├── core/
│   ├── schema.py                 # Common forensic data models (NormalizedEvent, DetectionFinding, etc.)
│   ├── ingestion.py              # Multi-file upload handling, SHA-256 hashing, format detection, size limits
│   ├── normalizer.py             # Field validation, UTC normalization, HTML/control-char sanitization
│   ├── pipeline.py               # End-to-end investigation orchestrator
│   ├── parsers/
│   │   ├── base.py               # BaseParser interface & timestamp parsers (RFC 3164, ISO-8601, Apache CLF)
│   │   ├── auth_parser.py        # Linux auth.log / secure parser
│   │   ├── syslog_parser.py      # Linux syslog / messages parser
│   │   └── apache_parser.py      # Apache Common/Combined access log parser
│   ├── detection/
│   │   ├── config.py             # Configurable rule thresholds & time windows
│   │   └── engine.py             # Transparent rule-based detection engine (Rules 1–6)
│   ├── correlation/
│   │   ├── engine.py             # Independent suspicious activity group clustering & sequence analysis
│   │   └── timeline.py           # Chronological incident timeline reconstructor
│   └── reporting/
│       ├── builder.py            # InvestigationReportBuilder (observations, hypotheses, conclusions, limitations)
│       └── exporter.py           # JSON report, CSV normalized events, CSV detection findings exporters
├── ai/
│   ├── interface.py              # Read-only AIInvestigationContext & BaseAIAssistant contract (disabled in MVP)
│   └── README.md                 # Future AI assistant integration contract
├── sample_logs/                  # Synthetic multi-source incident logs for verification
│   ├── auth_incident.log
│   ├── syslog_incident.log
│   └── apache_access.log
└── tests/                        # Unit, integration, security, and dashboard smoke tests
```

---

## Implemented Features

1. **Evidence Ingestion & Chain of Custody (`core/ingestion.py`)**
   - Multi-file simultaneous upload with configurable per-file (25 MB) and total (100 MB) size limits.
   - Automatic log format detection (`auth_log`, `syslog`, `apache_access`, `unknown`).
   - Unique Evidence IDs (`EVD-001`, ...), original filename preservation, and **SHA-256** cryptographic hashes.
   - Untrusted input handling: uploaded content is never executed, non-UTF-8 bytes are safely replaced, and untrusted text is escaped before HTML rendering.

2. **Log Parsing & Normalization (`core/parsers/`, `core/normalizer.py`)**
   - Separate parsers for Linux `auth.log`/`secure`, Linux `syslog`, and Apache access logs.
   - Common `NormalizedEvent` schema (`timestamp`, `source`, `event_type`, `source_ip`, `destination_ip`, `username`, `action`, `status`, `severity`, `raw_log`, `evidence_id`, `line_number`).
   - Missing fields remain `None` (never fabricated).
   - Malformed lines and invalid timestamps are preserved in `parse_errors` for manual review.

3. **Rule-Based Detection Engine (`core/detection/engine.py`)**
   - **Rule 1 – Repeated Authentication Failures:** Sliding-window failed authentication bursts per source IP.
   - **Rule 2 – Successful Login After Repeated Failures:** Successful login following multiple failures for the same IP and username within a configurable window.
   - **Rule 3 – Privilege Escalation Indicators:** Failed/denied `sudo`, sensitive privileged commands via `sudo`, interactive `su` to `root`, and additions to privileged groups (`sudo`, `wheel`, `adm`, etc.).
   - **Rule 4 – Account Creation:** New local accounts (`useradd`/`adduser`) correlated with preceding authentication or `sudo` events.
   - **Rule 5 – Suspicious Web Activity:** Excessive HTTP 404 enumeration bursts, malicious request patterns (path traversal, SQLi, RCE/config probes, scanner user-agents), and 404-to-200/302 access sequences.
   - **Rule 6 – Cross-Source Correlation:** Shared IPs or usernames appearing across multiple log sources (`auth.log`, `syslog`, `apache_access`) within a configurable window.

4. **Correlation & Timeline Reconstruction (`core/correlation/`)**
   - Clusters related detections and context events into **independent suspicious activity groups** (`INC-GRP-001`, ...) without assuming a single attacker.
   - Reconstructs chronological timelines and candidate activity sequences.

5. **Dark-Themed Investigation Dashboard (`app.py`)**
   - **A. Investigation Overview** — Metrics, source/severity charts, observations, and correlated groups.
   - **B. Evidence Explorer** — Evidence custody table, raw log search, timestamp/IP/username filters, raw file viewer, and parse error inspector.
   - **C. Incident Timeline** — Interactive Plotly severity timeline, source/event filters, and per-event raw evidence inspector.
   - **D. Findings & Detection** — Filterable alert table, rule explanations, observations vs. hypotheses, supporting log lines, and correlated group sequences.
   - **E. Investigation Report & Exports** — Suspected entry points, suspicious IPs, affected accounts, limitations, recommendations, and downloadable JSON/CSV exports.

6. **Future AI Integration Boundary (`ai/interface.py`)**
   - Provides a read-only `AIInvestigationContext` and `BaseAIAssistant` contract (`NoOpAIAssistant` in MVP) so a future AI assistant can explain findings and propose next steps without altering deterministic results or fabricating evidence.

---

## Installation & Execution

### Prerequisites
- Python 3.12+ (verified on Python 3.14.7)

### Install Dependencies
```powershell
python -m pip install -r requirements.txt
```

### Run the Streamlit Dashboard
```powershell
python -m streamlit run app.py
```

Once open in your browser:
- Upload your collected log files via the left sidebar, **or**
- Click **Load Sample Logs** in the sidebar to run the full pipeline on the synthetic multi-source dataset in `sample_logs/`.

### Run the Automated Test Suite
```powershell
python -m pytest -v
```

---

## Known Limitations

- **Log-only visibility:** Analysis is restricted to uploaded log files; unlogged in-memory activity, deleted log entries, or host filesystem artifacts are not visible without additional telemetry.
- **RFC 3164 syslog timestamps:** Traditional Linux `auth.log` and `syslog` headers omit the year and timezone; TraceBack normalizes these using the configurable reference year (UTC).
- **Rule-based thresholds:** Detection coverage depends on configured thresholds and signature patterns; novel or low-and-slow activity outside configured windows may not trigger alerts.
- **Correlation is associative, not causal proof:** Correlated activity groups and candidate attack sequences represent investigative hypotheses requiring corroboration against host artifacts and change-management records.
- **In-memory MVP state:** Per the MVP specification, no persistent database is used; evidence and results live in the active Streamlit session and should be exported via JSON/CSV for archival.
