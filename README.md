# NetAegis — Adaptive DDoS Intrusion Prevention System

NetAegis monitors network traffic and the workload its own defenses generate. A burst can consume CPU, queue capacity, firewall operations and evidence storage at the same time. The Defense Guardian measures that pressure and adapts evidence sampling, dashboard update frequency and mitigation budgets while the detectors continue evaluating traffic.

The project is a research prototype for a locally operated Kali Linux VM. The SOC dashboard exposes what the detectors observed, how the Guardian responded, which actions were evaluated or applied, and which records support the result.

## Start on Kali Linux

From the project directory, install the Python environment once. Packages can also be installed from a local wheelhouse for an offline VM.

```bash
sudo apt install python3-venv curl util-linux
./scripts/setup_kali.sh
./run_demo.sh
```

Open **http://127.0.0.1:8000/** inside the Kali VM. FastAPI serves the API and the local HTML, CSS and JavaScript assets on the same port. No frontend build, CDN or Node.js process is required. Open **http://127.0.0.1:8000/docs** for the interactive API. Stop the service with `./stop_netaegis.sh`.

Use `./run_netaegis.sh` to start with the existing configuration. Both launchers check Python 3.11+, virtualenv imports, dashboard assets, configuration, SQLite and API health. Configuration comes from the process environment, `.env`, and the threshold and firewall policies in `config/`. The setup script creates `.env` only when it is absent.

Additional entry points:

```bash
./venv/bin/python main.py --mode monitor --duration 10
./venv/bin/python main.py --mode simulation --scenario syn_flood
./venv/bin/python main.py --mode demo
./venv/bin/python experiments.py
```

## Architecture

```text
Scapy passive capture → bounded metadata queue ┐
                                                 ├→ rolling features → detectors → classification and risk
Simulation Lab → bounded in-memory metadata ────┘
   → Defense Guardian → mitigation validation → incident and evidence records
   → SQLite history → FastAPI and WebSocket → SOC dashboard
```

| Package | Responsibility |
| --- | --- |
| `detection/` | IPv4 metadata capture, bounded rolling packet windows, source diversity, SYN/UDP/ICMP, volume and EWMA detection, risk and classification |
| `defense_guardian/` | Alert pressure, psutil measurements, DAI, action budgets, state transitions and gradual recovery |
| `mitigation/` | Policy selection, protected-range validation, temporary block tracking, Linux firewall adapters and local rate-policy tracking |
| `evidence/` | Guardian-aware metadata collection, optional source-filtered PCAP capture and JSON reports |
| `storage/` | SQLite schema, migrations and repositories for windows, incidents, decisions and evidence references |
| `analytics/` | Historical distributions, live-vs-simulation outcomes and labeled evaluation summaries |
| `simulation/` | In-memory scenarios, experiment tracking and CLI demonstration |
| `dashboard/` | FastAPI contracts, WebSocket fan-out, and ten local SOC views |
| `ml/` | Optional model loading and inference when configured with a trained local model |
| `core_runtime.py` | Shared pipeline, serialized worker execution, telemetry publishing and scheduled maintenance |

## Detection and Guardian logic

- The SYN detector uses SYN-only attempts, SYN/ACK imbalance and TCP traffic share. UDP and ICMP detectors combine protocol volume, share and concentration. Volumetric detection compares total PPS and bandwidth to configured and baseline-relative thresholds.
- EWMA updates the PPS mean as **μₜ = (1 − α)μₜ₋₁ + αxₜ** and variance as **vₜ = (1 − α)vₜ₋₁ + α(xₜ − μₜ₋₁)²**. The detector compares a sample against **μ + z × max(√v, minimum standard deviation)** after warm-up. The analyzer excludes confirmed attack windows from the baseline.
- Shannon source entropy is **H = −Σ pᵢ log₂(pᵢ)** in bits, where **pᵢ** is one source's fraction of observed packets. A concentrated single source yields zero bits. The dashboard shows source shares from the observed window.
- The classifier combines detector scores and agreement. Risk is **0.55 × weighted detector score + 0.45 × strongest detector score**, clamped to 0–100. Confidence is a separate detector-derived value. The classifier deduplicates repeated detections within the configured interval.

The six-component **Defense Amplification Index** is **100 × Σ(weight × pressure)**. Each pressure is the corresponding measurement divided by its configured budget and clamped to 0–1.

| Pressure | Default weight | Default normalization budget |
| --- | ---: | ---: |
| Alert rate | 0.20 | 10 alerts/s |
| Queue depth | 0.20 | 1,000 pending items |
| Firewall action rate | 0.20 | 2 actions/s |
| Evidence volume | 0.15 | 500 MiB |
| CPU utilization | 0.15 | 85% |
| Memory utilization | 0.10 | 85% |

The state machine uses the larger of the six-component score and the legacy Guardian score. The default thresholds are WATCH at 40, GUARDED at 70 and recovery stability at or below 30. Hysteresis holds WATCH through intermediate pressure. GUARDED enters RECOVERY when pressure drops below WATCH. RECOVERY restores functions over three stable evaluations by default. New pressure can interrupt recovery. The Guardian view displays the calculated score, state-driving score, reasons, components, contributions, and action budget. Manual recovery requests evaluate the current workload.

## Simulation, mitigation and evidence

Simulation accepts Normal Traffic, SYN, UDP, ICMP, distributed sources, volumetric spike, mixed, duplicate alerts, high defensive workload, and recovery. Metadata generation runs inside the process using documentation-address sources. The dashboard allows 1–60 samples at one-second intervals, intensity 1–10 and up to 200 selected sources. Pausing holds the next sample. Reset clears the current simulation view and active traffic windows. Historical records remain in SQLite.

Start a normal sample before demonstrating floods. Use the high-workload scenario to exercise the Guardian with labeled synthetic pressure. The separate System Resources panel uses measured host CPU, RAM, disk, network counters and application RSS. Experiment labels are scenario ground truth. Accuracy measures binary attack/normal classification at the window level.

The default firewall mode is `dry_run`. Protected networks, loopback and management addresses are checked by the action validator. Active dry-run blocks are simulated policy records. A policy recommendation or tracked rate limit is an application decision and carries its own result status. Kernel firewall changes require selecting live mode, explicitly setting `LIVE_FIREWALL_AUTHORIZED=true`, enabling passive capture, identifying management IPs and configuring an operator HMAC secret of at least 32 characters. Live firewalls and PCAP collection require verification on a provisioned test VM with the relevant permissions and firewall topology. The iptables mode expects the configured chain to be attached to INPUT by the operator. The ipset and nftables modes verify membership in the configured set. The firewall policy must route relevant traffic through that set. Review managed rules after an ungraceful process exit.

PCAP is opt-in and scoped to an observed source on the configured interface. The evidence view publishes a download control when the stored capture is complete, present and within the configured directory. A current timestamp and path-bound HMAC signature are required to download it. Reports export as JSON. SQLite retains structured metadata across restarts. Set `PCAP_RETENTION_FILES` and `MAX_PCAP_STORAGE_MB` to constrain packet capture storage. `DATABASE_RETENTION_DAYS=0` keeps historical database records indefinitely.

## Data and API

| Table | Contents |
| --- | --- |
| `incidents` | Classification, source, severity, window features, initial DAI, mitigation, evidence and observed times |
| `traffic_metrics` | Aggregate rates, protocol counts, entropy, timeline series and processing latencies |
| `guardian_metrics` | DAI snapshots and pressure components |
| `mitigation_actions` | Action, mode, target, outcome and TTL |
| `audit_events` | Operator actions and recovery evaluations |
| `system_metrics` | CPU, RAM, disk, queue and processing time |
| `guardian_decisions`, `recovery_events` | State changes, recorded reasons and restoration |
| `experiment_results` | Scenario labels, counts, timings, utilization and final state |

Indexes support time, incident and category lookups. The application upgrades existing SQLite files when it starts. Historical rows from older releases may lack newer measurements. Persistent analytics uses measured detection and mitigation decision timings and recorded labeled simulation windows.

- **Telemetry** — GET `/api/health`, `/api/overview`, `/api/traffic`, `/api/traffic/history`, `/api/detection`, `/api/resources`, `/api/settings`
- **Guardian and response** — GET `/api/guardian`, `/api/mitigation`, `/api/events`; POST `/api/guardian/recovery`, `/api/mitigation/dry-run`, `/api/mitigation/unblock`
- **Evidence and history** — GET `/api/incidents`, `/api/incidents/{id}`, `/api/evidence`, `/api/evidence/{id}`, `/api/evidence/{id}/pcap`, `/api/reports/incidents/{id}`, `/api/analytics`
- **Simulation** — GET `/api/simulation/status`; POST `/api/simulation/{start,pause,resume,stop,reset}`
- **Streaming** — `/ws/dashboard` with `/ws/live` retained for existing callers. Frames have `schema_version`, `event_type`, UTC `timestamp`, and `data`. The server drops stale telemetry for slow peers. The browser reconnects automatically.

Incident history accepts bounded `limit` and `offset`, plus severity, status and blocked filters. Traffic history accepts a UTC `before` cursor and a bounded `limit`. The local service restricts browser origins and uses a per-client request limit. When `HMAC_SECRET` is configured, the dashboard signs `<timestamp>:POST:<path>:<exact body>` using HMAC-SHA256. Send the timestamp in epoch milliseconds as `X-NetAegis-Timestamp` and the hex digest in `X-NetAegis-Signature`. The validity window is 30 seconds. Dry-run mode also accepts the original body-only signature. PCAP downloads sign `<timestamp>:GET:<path>`. The dashboard prompts for the operator secret and holds the imported signing key in page memory.

## Verification

```bash
PACKET_CAPTURE_ENABLED=false FIREWALL_MODE=dry_run ./venv/bin/python -m pytest -q
sudo apt install chromium chromium-driver
./venv/bin/python tests/browser_smoke.py
```

The browser smoke test starts the service on a temporary loopback port and database, exercises the UI, restarts the backend to verify reconnection and stops it afterwards. An existing instance managed by the startup script must be stopped first. The suite includes passive detector and Guardian units, dry-run validation, read-only Guardian polling, simulation, evidence persistence, WebSocket clients and origin policies.

## Limitations and future work

Capture currently normalizes IPv4 metadata. The project has a single local operator, SQLite storage and no geolocation database. Incident reports use JSON. The measured simulation classification rates describe the configured synthetic scenarios. Future extensions include IPv6 features, role-based access, PDF rendering, and external labeled evaluation datasets. [Integration audit](INTEGRATION_REPORT.md) · [Ten-minute demo](DEMO_GUIDE.md)

## Reproducible scientific validation

Run `./run_validation.sh` for the independent mathematical oracle, regression suite, paired synthetic study, Chromium checks and artifact generation. The runner uses a temporary database, separate loopback port and process-owned test servers. A return code of 1 can indicate an acceptance-matrix failure even when pytest passes. The reference run retained legitimate UDP and handshake false positives rather than changing scenario labels.

Use `./run_validation.sh --soak-seconds 900` for the bounded stability run. With explicit operator authorization, `./run_validation.sh --isolated-network` creates disposable user/network namespaces, confirms no default routes, runs a few ordinary TCP/UDP/ICMP operations on a private virtual link, and cleans up. That lab can verify the kernel facility without overriding the application's protected-address rules.

[Final test report](artifacts/reports/FINAL_TEST_REPORT.md) · [Research evaluation](artifacts/reports/RESEARCH_EVALUATION.md) · [Scenario matrix](artifacts/validation/TEST_MATRIX.csv)
