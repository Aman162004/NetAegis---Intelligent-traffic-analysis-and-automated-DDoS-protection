# NetAegis integration audit

## Existing architecture

| Area | Modules and responsibilities |
| --- | --- |
| Entrypoints | `main.py` builds the integrated FastAPI app, serves the local dashboard and provides CLI monitoring, simulation, demo and tests. `app.py` exposes an older standalone reflexive Guardian API. `core_runtime.py` owns the integrated cycle, worker handoff, telemetry and persistence. |
| Detection | `packet_sniffer` passively captures IPv4 via Scapy, normalizes metadata and bounds the capture queue. `models` defines typed metadata, windows and results. `feature_extractor` maintains rolling packet windows. `source_diversity` measures Shannon entropy and source concentration. `traffic_analyzer` coordinates protocol, volume and anomaly detectors, risk scoring and classification. |
| Detectors | `syn_detector` uses SYN volume, SYN/ACK imbalance and traffic share. `udp_detector` and `icmp_detector` compare protocol rates, share and concentration signals. `volumetric_detector` compares total rate and bandwidth to static and adaptive thresholds. `anomaly_detector` maintains an EWMA baseline and excludes confirmed attack windows. `risk_scorer` combines configured indicators. `threat_classifier` selects a classification and deduplicates alerts. |
| Guardian | `guardian_engine` combines `alert_pressure`, `resource_monitor`, `dai_calculator`, legacy `defense_amplification`, `defense_budget`, `defense_state` and `recovery_controller`. The state machine uses the maximum of legacy and six-component DAI. It enters WATCH at 40 and GUARDED at 70 by default, and gradually restores functions after stable low-pressure windows. The six-component score is the weighted sum of normalized alert, queue, firewall, evidence, CPU and memory pressures. |
| Mitigation | `mitigation_engine` evaluates risk, confidence, persistence and safety. `action_validator` protects management and reserved targets. `firewall_manager` uses subprocess argument lists for supported Linux backends. `ipset_manager` implements ipset operations. `blocklist_manager` tracks temporary blocks. `rate_limiter` tracks application policy. Rate-limit records alone do not establish kernel enforcement. |
| Evidence | `evidence_collector` captures structured incident metadata with sampling. `pcap_manager` optionally starts bounded tcpdump jobs. `incident_report` creates JSON reports. |
| Storage | `database` sets up SQLite WAL, transactions and indexes. `event_repository` stores incidents, mitigation and audit events. `traffic_repository` stores aggregated windows and resource samples. `guardian_repository` stores DAI, decisions, recoveries and experiments. |
| Analytics and ML | `attack_statistics` aggregates incidents and evaluates labeled data. `protocol_analytics` and `traffic_analytics` query persisted traffic. `performance_metrics` aggregates timing and Guardian data. `ml` includes optional model loading, feature preparation, inference and evaluation. |
| Simulation | `scenarios` generates bounded in-memory metadata. `traffic_simulator` calls the existing runtime with labeled synthetic windows and optional workload overrides. `demo_runner`, `simulate_guardian.py` and `experiments.py` are scripted entry points. |
| Configuration and UI | `config/settings.py` loads dotenv and YAML and validates settings. `logging_config` provides rotating, redacted logs. The active dashboard is the static HTML/CSS/JavaScript under `dashboard/static`. Its Chart.js CDN requires internet at baseline. |

## Existing interfaces and database

- GET `/api/health`, `/api/overview`, `/api/traffic`, `/api/traffic/current`, `/api/traffic/history`, `/api/detection`, `/api/guardian`, `/api/guardian/status`, `/api/guardian/history`.
- GET `/api/incidents`, `/api/incidents/{incident_id}`, `/api/mitigation`, `/api/mitigation/actions`, `/api/resources`, `/api/analytics`, `/api/analytics/summary`, `/api/analytics/performance`.
- GET `/api/evidence`, `/api/evidence/{incident_id}`, `/api/evidence/{incident_id}/pcap`, `/api/reports/{incident_id}`, `/api/reports/incidents/{incident_id}`, `/api/settings`, `/api/events`, `/api/simulation/status`.
- POST `/api/simulation/{start,stop,pause,resume,reset}`, `/api/mitigation/{dry-run,unblock}`, `/api/guardian/recovery`, and legacy GET `/guardian/status` and POST `/guardian/event`.
- WebSocket aliases `/ws/live` and `/ws/dashboard` share a manager with rate control and a per-client queue. Broadcast currently drains the queue inline and can wait on a slow peer. Heartbeat and broadcast both write directly to the socket. Timestamps mix Unix time with UTC strings.
- Existing database tables verified with read-only SQLite inspection are `incidents`, `traffic_metrics`, `guardian_metrics`, `mitigation_actions`, `audit_events`, `system_metrics`, `guardian_decisions`, `recovery_events`, and `experiment_results`. SQLite also maintains `sqlite_sequence`.

## Gaps and baseline

- GET Guardian status reevaluates workload and can advance state during UI polling. Monitor and simulator can mutate shared windows. Simulation shutdown cancels tasks without waiting, and simulated and live traffic and mitigation require stronger isolation. A dry-run preview mutates mitigation persistence and cooldown. Some policy-only and dry-run outcomes look like verified enforcement.
- Evidence metadata is volatile, normal cycles collect evidence, and PCAP availability is based on file presence alone. Existing storage retention is callable but unscheduled. Historical windows lack several chart series and experiment history drops labeled window counts.
- Dashboard lacks interactive topology, navigation, several investigation views and meaningful readiness feedback. Incident rendering interpolates untrusted strings into HTML. Browser origin checks, administrative access and PCAP authorization require hardening.
- Existing engine suites passed 21 tests. Full baseline timed out entering Starlette TestClient. The stack showed it waiting in AnyIO's blocking portal before the first request. The installed virtual environment is Python 3.14.10 on Kali ARM64. Chromium is installed. The reference image is absent from the attachment, so the textual layout and palette guide the redesign.

## Implementation plan

1. Audit and back up source and SQLite. Preserve the existing dotenv file.
2. Serialize runtime work, isolate simulation state and shut down capture and background work cleanly.
3. Publish a consistent telemetry envelope on existing routes and WebSocket aliases. Preserve existing fields and paths for callers.
4. Build the compact offline SOC dashboard and interactive topology with the current local frontend.
5. Surface actual Guardian components, budgets, pressure, transitions and recovery.
6. Complete bounded simulation controls and labeled experiment summaries.
7. Persist investigation evidence, connect reports and gate PCAP downloads.
8. Extend historical storage and analytics with measurements and retention.
9. Harden local administration and browser access, and verify live mode requires deliberate configuration.
10. Exercise the engine suites, integration flows and responsive dashboard in Chromium.
11. Verify startup and shutdown and document deployment and the demonstration.

## Implementation and verification record

| Phase | Main files updated | Result |
| --- | --- | --- |
| 1. Audit | `INTEGRATION_REPORT.md` | Mapped the existing project, baseline tests and SQLite tables. Backed up the source and SQLite before integration. |
| 2. Runtime | `core_runtime.py`, `main.py`, `detection/threat_classifier.py` | Added serialized engine work, batched persistence, capture locking, maintenance and coordinated shutdown. |
| 3. API and streams | `dashboard/routes.py`, `dashboard/websocket_manager.py` | Added typed core responses, filters, a versioned UTC event envelope, bounded fan-out and origin checks. Verified two simultaneous clients. |
| 4. SOC | `dashboard/static/index.html`, `dashboard/static/css/style.css`, `dashboard/static/js/{api,charts,dashboard}.js` | Rebuilt the dashboard in the existing frontend framework. Verified live controls and compact layouts in Chromium. |
| 5. Guardian | `defense_guardian/guardian_engine.py`, `core_runtime.py` | Exposed all six contributions and the state-driving score. Separated read-only status and recovery evaluation. Verified GUARDED and gradual RECOVERY. |
| 6. Simulation | `simulation/traffic_simulator.py`, `dashboard/routes.py` | Added single-run ownership, bounded duration and source controls, uniform pause/stop behavior and labeled aggregation. |
| 7. Investigation | `evidence/{evidence_collector,pcap_manager,incident_report}.py`, `storage/event_repository.py` | Persisted evidence references and initial DAI. Verified signed download with a complete PCAP fixture and rejection of truncated content. |
| 8. Analytics | `analytics/{attack_statistics,performance_metrics}.py`, `storage/{database,traffic_repository,guardian_repository}.py` | Migrated historical windows, incident timing and labeled experiment fields. Added measured classifications, latencies and retention. |
| 9. Security | `config/settings.py`, `main.py`, `dashboard/routes.py`, `mitigation/{blocklist_manager,firewall_manager,mitigation_engine}.py` | Reused the existing target validator. Restricted browser origin, required explicit live authorization, distinguished dry-run outcomes, required signed PCAP access, and recorded operator actions. |
| 10. Verification | `tests/test_soc.py`, `tests/browser_smoke.py` | Kept the existing test suites and added API, scenario, evidence, access and browser regressions. |
| 11. Startup and docs | `run_netaegis.sh`, `run_demo.sh`, `stop_netaegis.sh`, `scripts/{start,stop}.sh`, `.env.example`, `.gitignore`, `package.json`, `requirements.txt`, `README.md`, `DEMO_GUIDE.md` | Verified the local startup and shutdown path and wrote a ten-minute walkthrough. The existing dotenv file was preserved. |

### Final results

- **Backend** — 35 passed on Kali ARM64 and Python 3.14.10. Starlette emitted one warning about its current TestClient HTTP dependency.
- **Chromium** — Passed at 1920×1080, 1600×900, 1366×768 and mobile width. Covered loading, empty states, simulation start/pause/resume/stop, source inspection, chart pause/clear/history, incident filters and details, Guardian pressures, server restart and WebSocket reconnection.
- **Startup** — The Chromium test exercised the demo launcher and stop script twice on a temporary loopback port and database.
- **Scope** — Verification used in-memory traffic, dry-run policy and a PCAP fixture. Live firewall changes and live packet collection still need target-network validation. JSON is the supported report export. The written design brief guided the UI because the attachment contained only text.

The source archive is `../NetAegis-pre-integration-2026-12-02.tar.gz`. The SQLite backup is `../NetAegis-pre-integration-2026-12-02.sqlite3`. The source archive excludes `.env`, virtual environments, caches and runtime artifacts.
