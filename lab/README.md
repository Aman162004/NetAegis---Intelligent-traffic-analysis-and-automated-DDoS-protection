# NetAegis laboratory and blind evaluation

Run from the NetAegis project directory. The offline commands use the existing virtual environment, checked-in YAML policies, and disposable SQLite databases. Choose a new output directory for every run.

## Offline measurements

```bash
venv/bin/python -m lab.evaluation synthetic --output artifacts/reproduction/synthetic
venv/bin/python -m lab.evaluation stress --seed 13427 --output artifacts/reproduction/guardian
venv/bin/python -m lab.evaluation pcap /path/to/trace.pcap --labels /path/to/intervals.csv \
  --provenance 'Publisher, capture date, subset and label derivation' --output artifacts/reproduction/recorded
```

The default randomized test uses six seeds. Each seed begins with 12 calibration windows and scores 26 shuffled windows. Trace generation varies client sets, packet timing, protocol mix, packet sizes and legitimate bursts. Attack-like signatures exist only in in-memory packet metadata. The runner applies the same observation batches to both Guardian configurations. The label manifest stays outside the production runtime and is joined after both runs have emitted predictions.

The Guardian workload stages up to 1,300 observations plus the remainder of the last enqueued batch in the actual bounded queue. It consumes those observations through the usual metadata drain, runs a bounded local workload, and waits slightly longer than the Guardian's event horizon before the quiet windows. Capture counters do not include this offline queue activity. Guardian-disabled mode still collects host measurements and computes both DAI variants.

PCAP ingestion accepts Scapy-supported PCAP and PCAPNG link types, including the Linux cooked format in the local sample. It does not open a capture or transmission socket. The adapter groups by exact recorded epoch timestamp into half-open UTC bins and preserves the original timestamp representation in CSV. The production metadata field uses floating-point epoch seconds and IPv4 decoding. Packet size is the byte length of the captured frame, which can differ from wire length in truncated or anonymized captures. Sorting is stable within each bin. Empty bins between records are included. The default bound is 100,000 records or 360 bins and the output records whether a bound was reached.

An independent window label file uses these CSV columns. Epoch seconds are UTC and intervals are half-open.

```csv
start_epoch,end_epoch,label,attack
1700000000,1700000010,benign,false
1700000010,1700000030,attack_family,true
```

For CIC, derive this manifest from independently verified timings or labeled flows for the same captured interface, victim scope and time zone. Only assert a label when it applies to the entire window. Keep uncertain, mixed-label, edge and unlabeled windows out of scored denominators. For CAIDA, review the usage terms and document the trace's anonymization, removed payload and attack-oriented selection when interpreting results. A capture with attack traffic and victim responses may offer little basis for estimating legitimate false positives. [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) · [CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html) · [CAIDA DDoS 2007](https://www.caida.org/catalog/datasets/ddos-20070804_dataset/)

```bash
venv/bin/python -m lab.evaluation pcap \
  ../NetAegis_backup/pcap_captures/threat_45.33.21.100_1793301319.pcap \
  --provenance 'Legacy local loopback capture; original generation method unverified; no independent labels' \
  --output artifacts/reproduction/legacy_recorded

MPLCONFIGDIR="$(mktemp -d)" /usr/bin/python3 -m lab.charts \
  artifacts/reproduction/synthetic artifacts/reproduction/guardian

venv/bin/python -m lab.screenshots artifacts/reproduction/synthetic
venv/bin/python -m lab.screenshots artifacts/reproduction/legacy_recorded
venv/bin/python -m lab.screenshots artifacts/reproduction/synthetic --verify-api
venv/bin/python -m lab.screenshots artifacts/reproduction/legacy_recorded --verify-api
```

Charts require Matplotlib. Dashboard evidence requires a loopback socket, Chromium and ChromeDriver. The screenshot command checks the measured PPS, input mode and dry-run firewall display in the production SOC. It uses the saved observation from the run on a disposable server.

## Authorized Linux network experiments

The capture and firewall commands each require explicit authorization. They use a fresh Linux user and network namespace with capabilities scoped to the disposable namespaces. Host route and address inspection is read-only. The candidate subnet is chosen from unused RFC 1918 space. A private bridge connects three randomized clients in separate network namespaces. Before ordinary HTTP, TCP, UDP or ICMP probes begin, the program verifies that only lab links exist and that external routes are unavailable. It requires local `ip`, `unshare`, `nsenter`, `ping`, and either `tcpdump` or `iptables`. Namespace or kernel permission failures stop the experiment.

```bash
venv/bin/python -m lab.live capture --authorized --seed 13427 --windows 2 \
  --output artifacts/reproduction/live
venv/bin/python -m lab.live firewall --authorized --seed 13427 \
  --output artifacts/reproduction/firewall
venv/bin/python -m lab.live cleanup
```

Scapy and tcpdump observe the same explicitly selected bridge. Capture diagnostics compare per-frame addresses, protocol, TCP flags, ports, byte length and timestamps within 1 ms, plus queue and kernel drop counts. Scapy uses the ordinary rolling-window runtime for that experiment. There is no fallback traffic source for live capture.

The firewall command exercises an explicitly scoped kernel rule and verifies it with ordinary HTTP from the selected and control clients. NetAegis retains its private-address protections and operates in dry-run. A selected-client rejection counts as an enforcement check, while the unaffected client's response counts toward legitimate control availability. The kernel rule is removed in a cleanup block and namespace expiry provides an additional cleanup mechanism. Use Ctrl+C to stop the supervised command. The launcher has an 80-second bound and kills the owned process group on exit. Anonymous namespaces release their links and rules when the owned processes exit, so there is no named network resource for the cleanup command to delete.

## Interpreting latency and Guardian evidence

Confusion metrics use one record per observation window and treat SUSPICIOUS or CONFIRMED_ATTACK as positive. Scored synthetic windows exclude the calibration period. Classification output and identity are available in the predictions CSV. Incident latency measures declared onset to the end of the first positive scored window, using the observation clock. Detector and mitigation-policy timings use wall-clock compute durations. Verified enforcement duration requires a real scoped rule and a connectivity check. The firewall probe's duration includes the client timeout. Recovery CSV rows record elapsed observation time between the RECOVERY and NORMAL window boundaries. Alert and budget expiration still use wall time.

The primary packet-only evaluation cannot characterize network backpressure or legitimate service availability. The queue workload measures Guardian pressure without requiring a live source. Application rate-limit recommendations and dry-run block decisions represent policy activity. Kernel connectivity is measured only by the separately authorized firewall command.
