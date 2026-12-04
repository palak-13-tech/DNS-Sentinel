# DNS / SENTINEL

Local DNS telemetry, risk analysis, alerting, and non-intrusive website metadata verification built with Streamlit and Scapy.

## Project Structure

- `main.py` — Thin Streamlit entry point (`run_dashboard()`), auth gate, sidebar/header setup, and page routing.
- `config.py` — Environment-variable configuration (`DB_PATH`, `PASSWORD_HASH_ITERATIONS`, `SUSPICIOUS_TLDS`, risk thresholds).
- `core/` — Pure domain logic with no Streamlit dependency (`constants.py`, `entropy.py`, `domain_parser.py`, `risk_engine.py`).
- `intel/` — External metadata and threat-intelligence lookups (`virustotal.py`, `dns_resolver.py`, `tls_check.py`, `rdap_age.py`, `safe_browsing.py`, `urlhaus.py`, `typosquat.py`).
- `database/` — SQLite connection, schema initialization, and query/alert/user repositories.
- `auth/` — Password hashing (`service.py`) and login/signup UI (`ui.py`).
- `capture/` — Real-time Scapy DNS packet capture and query/response correlation (`monitor.py`).
- `services/` — Application services with no UI dependency (`website_checker.py`).
- `ui/` — Shared CSS, formatters, reusable components, sidebar, and live top status header.
- `views/` — Individual Streamlit page renderers (named `views/` to avoid Streamlit multipage auto-discovery).
- `tests/` — Unit tests for parsing, entropy, risk engine, database repositories, and website checker.

## Setup

```powershell
python -m pip install -r requirements.txt
```

Optionally copy `.env.example` values into your environment before launching:

```powershell
$env:DNS_VIRUSTOTAL_API_KEY = "your_virustotal_api_key"
$env:DNS_SAFE_BROWSING_API_KEY = "your_safe_browsing_api_key"
$env:DNS_URLHAUS_AUTH_KEY = "your_urlhaus_auth_key"
```

## How to Run

From the project root:

```powershell
streamlit run main.py
```

### Windows Packet Capture Note (Npcap)

Live DNS packet capture (`UDP/TCP port 53`) uses Scapy. On Windows, install **Npcap** (with WinPcap API-compatible mode enabled) and run the terminal with packet-capture permissions if you want live packet sniffing. If capture is unavailable, the **Website Checker** and stored-log views still operate normally.

## Running Tests

```powershell
python -m compileall .
pytest
```
