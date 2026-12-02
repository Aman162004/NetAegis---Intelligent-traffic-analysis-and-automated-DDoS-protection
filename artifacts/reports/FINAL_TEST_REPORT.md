# NetAegis final test report

## Executive summary

Independent validation confirms the numerical formulas over the tested domain, live IPv4 capture in isolated namespaces, and bounded adaptation and recovery. The comparison supports a change in defensive policy under pressure. The measured workloads do not establish a reduction in resource use or sustained service availability.

**Regression tests:** 38 passed, 0 failed, 0 errors, 0 skipped. **Reference comparisons:** 960 passed, 0 failed. **Scenario matrix:** 22 passed, 2 failed, 1 blocked. **Browser:** PASS.

## Architecture and environment

Scapy or a synthetic adapter feeds bounded packet metadata into an extractor and protocol/anomaly detectors. Risk and threat classification feed the workload Guardian and policy engine. SQLite persists traffic and incidents. FastAPI exposes telemetry and browser frames.
Environment: Kali GNU/Linux Rolling, Python 3.14.10, 3 visible CPUs, 2956.09 MiB RAM. The original loopback health probe was UNREACHABLE; the separate test server was HEALTHY.

## Detection, Guardian and mitigation

The reference checks used offline PCAP decoding, window arithmetic, EWMA, entropy, risk, dose-response DAI contributions, alert pressure and concurrent budget exhaustion. Boundary and workload tests exercised WATCH, GUARDED, RECOVERY, repeated alerts, budget exhaustion, reopened pressure and persistence.
Failed scenarios: T02 Ordinary UDP monitoring datagrams, T04 Forty complete TCP handshakes. Blocked scenarios: T23 NetAegis-issued isolated live enforcement.

Live capture: **PASS**, production TCP/UDP/ICMP {'ICMP': 2, 'TCP': 10, 'UDP': 2}. Independent Ethernet counts {'ICMP': 2, 'TCP': 10, 'UDP': 2}. Queue drops 0. The interface ingress link counter includes other frames and excludes egress.
Scoped kernel rule check: **PASS** and ipset membership **PASS**. Application live enforcement remains **BLOCKED** because Protected private/reserved address: 10.203.254.2.

## Performance and stability

COMPLETED in 900.021 s, 898 cycles, 211,360 packets. Mean offered throughput 234.8 packets/s, 29,246 packets/s over measured processing calls only. Max capture queue before drain 520/5000; 0 cumulative drops. RSS 56.22 initial, 62.25 final, 64.88 peak MiB. SQLite integrity ok.

| Stage | Median / p95 |
| --- | --- |
| Feature extraction | 3.512 / 8.588 ms |
| Detector analysis | 0.142 / 0.270 ms |
| Guardian evaluation | 0.503 / 0.922 ms |
| Mitigation decision | 0.015 / 0.102 ms |
| Persistence group | 2.589 / 4.430 ms |
| Whole runtime processing call | 7.290 / 13.756 ms |
| simulation_POST_to_WebSocket_frame (n=1) | 25.596 / 25.596 ms |
| GET /api/health (n=10) | 3.623 / 11.988 ms |
| GET /api/overview (n=10) | 12.860 / 31.094 ms |

## Security, browser and corrected defects

Timestamped mutation replay returned 401 following the correction. Signed PCAP fixture and negative API checks passed where recorded. Chromium completed 5 layout sizes, state screenshots, DOM agreement checks, and WebSocket reconnection.

- Corrected capture startup with a previously absent runtime logs directory.
- Corrected premature capture readiness and handling of malformed packet metadata.
- Rejected invalid negative/non-finite DAI weights previously accepted by the weight-sum check.
- Rejected same-process replay of timestamped signed mutation requests.

The prior and corrected outputs were retained separately for those checks. Known detection false positives were retained. ML is NOT CONFIGURED; fallback and feature ordering were verified.

## Reproduction and evidence

```bash
./run_validation.sh
./run_validation.sh --soak-seconds 900
# Only with operator authorization
./run_validation.sh --isolated-network
```

The safe runner uses its own database, capture and report directories, server processes and loopback port. It exits 1 when the acceptance matrix contains failures. Exit 1 from the measured reference run reflects the documented detector false positives even though pytest and mathematical reference checks passed.

[Formula inventory](../validation/FORMULA_INVENTORY.md) · [Reference checks](../validation/FORMULA_VALIDATION.md) · [Scenario matrix](../validation/TEST_MATRIX.csv) · [Research evaluation](RESEARCH_EVALUATION.md) · [Security audit](../validation/SECURITY_AUDIT.md) · [Limitations](../validation/LIMITATIONS.md) · [Browser evidence](../validation/browser_results.json) · [Screenshots](../screenshots/) · [Charts](../charts/)
