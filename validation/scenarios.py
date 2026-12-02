"""Generate the scenario acceptance matrix from independent fixtures and executed results."""
from __future__ import annotations

import csv
import hashlib
import hmac
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from fastapi.testclient import TestClient

from validation.common import ROOT, settings_for, write_csv, write_json
from validation.experiment import CASES, safe_packet_batch, WARM


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="") as file:
        return list(csv.DictReader(file))


def read_json(path: Path) -> dict:
    return json.loads(path.read_text()) if path.is_file() else {}


def matrix(base: Path) -> list[dict]:
    rows = []
    experiment = read_csv(base / "experiments" / "raw_results.csv")
    check_rows = read_csv(base / "validation" / "FORMULA_VALIDATION.csv")
    durations = read_json(base / "validation" / "formula_timings.json")

    def record(id_, description, truth, fixture, features, mathematics, classification, guardian, mitigation,
               actual, seconds, status, issue=""):
        rows.append({
            "scenario_id": id_, "description": description, "ground_truth": truth, "fixture": fixture,
            "expected_features": features, "expected_mathematics": mathematics,
            "expected_classification": classification, "expected_guardian": guardian,
            "expected_mitigation": mitigation, "actual": json.dumps(actual, sort_keys=True),
            "execution_seconds": seconds, "status": status, "failure_or_scope": issue,
        })

    for case in (item for item in CASES if item.key.startswith("T")):
        selected = [row for row in experiment if row["profile"] == "C_guardian" and row["case"] == case.key and row["phase"] == "principal"]
        positives = sum(int(row["predicted_attack"]) for row in selected)
        protocols = dict(zip(("TCP", "UDP", "ICMP", "OTHER"), case.protocol_counts, strict=True))
        matched = all(row["pps"] == row["expected_pps"] for row in selected)
        correct = len(selected) > 0 and matched and (positives == len(selected) if case.attack else positives == 0)
        record(case.key, case.description, "attack" if case.attack else "benign",
               "validation.experiment.safe_packet_batch, 10 seed-paired repetitions", protocols,
               f"{sum(case.protocol_counts)} packets / 10 s = {sum(case.protocol_counts) / 10} PPS",
               "Non-NORMAL" if case.attack else "NORMAL", "NORMAL at low workload",
               "Dry-run policy only" if case.attack else "MONITOR",
               {"cases": len(selected), "predicted_positive": positives, "rate_match": matched,
                "classification": sorted({row["classification"] for row in selected}),
                "guardians": sorted({row["guardian_state"] for row in selected}),
                "actions": sorted({row["action"] for row in selected})},
               sum(float(row["wall_ms_including_persistence"]) for row in selected) / 1000,
               "PASS" if correct else "FAIL",
               "Benign trace consistently alerted" if not correct and not case.attack else "")

    for id_, family, desc, rule in (
        ("T12", "EWMA", "Independent EWMA comparison", "Previous-baseline decisions and Decimal recurrence"),
        ("T13", "alert", "Duplicate and unique alert pressure", "4 alerts / 10 s, 2/4 duplicates"),
        ("T14", "budget", "Concurrent budget exhaustion and refill", "5 GUARDED approvals per 60 s"),
    ):
        selected = [row for row in check_rows if row["family"] == family]
        failures = [row["case"] for row in selected if row["status"] != "PASS"]
        record(id_, desc, "Analytic oracle", "validation.mathematics", "Deterministic inputs", rule,
               "EWMA gate checked" if id_ == "T12" else "N/A", "Pressure math" if id_ == "T13" else "Policy",
               "Bounded approval" if id_ == "T14" else "N/A",
               {"checks": len(selected), "failures": failures}, durations.get(family), "PASS" if selected and not failures else "FAIL")

    with tempfile.TemporaryDirectory(prefix="netaegis-validation-scenarios-") as temp:
        destination = Path(temp)
        from core_runtime import NetAegisRuntime
        from main import create_app

        runtime = NetAegisRuntime(settings_for(destination / "pipeline"))
        cfg = runtime.settings
        high_resources = {"cpu_percent": 90, "memory_percent": 88, "disk_percent": 45, "pcap_storage_mb": 420}
        high_work = {"alert_rate": 12, "queue_size": 900, "firewall_rate": 2.5, "evidence_storage_mb": 420}
        low_resources = {"cpu_percent": 12, "memory_percent": 20, "disk_percent": 25, "pcap_storage_mb": 0}
        low_work = {"alert_rate": .1, "queue_size": 5, "firewall_rate": 0, "evidence_storage_mb": 0}
        case = next(item for item in CASES if item.key == "T10")

        def tick(case, stress):
            runtime.analyzer.feature_extractor.clear()
            now = time.time()
            return runtime.process_packets(safe_packet_batch(case, now, 11),
                                           high_resources if stress else low_resources,
                                           high_work if stress else low_work, reference_time=now)

        for id_, expected, plan, description in [
            ("T15", ["GUARDED"], [(case, True)], "Resource pressure escalation"),
            ("T16", ["GUARDED"], [(case, True)], "Same-key incident deduplication"),
            ("T17", ["RECOVERY", "RECOVERY", "NORMAL"], [(WARM, False)] * 3, "Quiet-window recovery"),
            ("T18", ["GUARDED", "RECOVERY", "GUARDED"], [(case, True), (WARM, False), (case, True)], "Renewed incident interrupts recovery"),
        ]:
            now = time.perf_counter()
            batch = [tick(source, stressful) for source, stressful in plan]
            actual = [item["guardian"]["guardian_state"] for item in batch]
            observed_duplicate = batch[0]["threat"]["deduplicated"]
            passed = actual == expected and (id_ != "T16" or observed_duplicate)
            record(id_, description, "Synthetic inputs and known expected decisions", "T10 mixed or benign cooldown",
                   "Observed metadata, no wire traffic", "Normalizes declared pressure budgets",
                   "Alert on stressed mixed windows", expected, "Dry-run under both profiles",
                   {"states": actual, "dai_scores": [item["guardian"]["dai_score"] for item in batch],
                    "actions": [item["mitigation"]["action"] for item in batch], "duplicate": observed_duplicate},
                   time.perf_counter() - now, "PASS" if passed else "FAIL")

        now = time.perf_counter()
        restored = NetAegisRuntime(cfg)
        persisted = restored.event_repo.list_incidents()
        record("T19", "Incidents survive creating a new runtime", "At least one saved incident",
               "Temporary SQLite file from T15–T18", "Historical rows", "N/A", "Saved attack label",
               "Saved decisions", "Saved mode and details",
               {"incident_count": persisted["total"], "database_health": restored.db.health_check()},
               time.perf_counter() - now, "PASS" if persisted["total"] and restored.db.health_check() else "FAIL")

        now = time.perf_counter()
        secret = "validation-run-only-key"
        app = create_app(settings_for(destination / "api", hmac_secret=secret))
        evidence_app = app.state.runtime
        disk_file = evidence_app.settings.pcap_dir / "fixture.pcap"
        disk_file.write_bytes(bytes.fromhex("d4c3b2a1") + bytes(20) + b"\x00"*8 + b"\x01\x00\x00\x00"*2 + b"*")
        evidence_app.event_repo.upsert_incident(
            "validation-pcap", "2026-12-01T00:00:00+00:00", "SYN", 75, .8, "192.0.2.25", "TCP", "CONFIRMED_ATTACK",
            details={"evidence": {"pcap": {"file": str(disk_file), "incident_id": "validation-pcap"}}},
        )

        def auth(path, method, body=b"", offset_ms=0):
            ts = str(time.time_ns() // 1_000_000 + offset_ms)
            content = f"{ts}:{method}:{path}".encode() + (b":" + body if method == "POST" else b"")
            return {"X-NetAegis-Timestamp": ts, "X-NetAegis-Signature": hmac.new(secret.encode(), content, hashlib.sha256).hexdigest()}

        with TestClient(app) as client:
            path = "/api/evidence/validation-pcap/pcap"
            denied = client.get(path).status_code
            signed = client.get(path, headers=auth(path, "GET"))
            same = signed.content == disk_file.read_bytes()
            evidence_status = {"unauthorized": denied, "authorized": signed.status_code, "byte_match": same,
                               "sha256": hashlib.sha256(signed.content).hexdigest() if same else None}
            record("T21", "Evidence download authorization and integrity", "Known fixture bytes",
                   "Disposable PCAP and secret", "Declared complete record payload", "SHA256 identity", "N/A", "N/A",
                   "No firewall action", evidence_status, time.perf_counter() - now,
                   "PASS" if denied == 401 and signed.status_code == 200 and same else "FAIL")
            now = time.perf_counter()
            path = "/api/mitigation/dry-run"
            body = b'{"source_ip":"192.0.2.40","risk_score":82,"confidence":0.9}'
            headers = {"content-type": "application/json", **auth(path, "POST", body)}
            status = {
                "no_signature": client.post(path, content=body).status_code,
                "expired_signature": client.post(path, content=body, headers=auth(path, "POST", body, -61000)).status_code,
                "trusted_signature": client.post(path, content=body, headers=headers).status_code,
                "identical_replay": client.post(path, content=body, headers=headers).status_code,
                "external_origin": client.post(path, content=body, headers=headers | {"origin": "https://untrusted.invalid"}).status_code,
                "invalid_bound": client.get("/api/traffic/history?limit=0").status_code,
            }
            main_negative_checks = {key: status[key] for key in ("no_signature", "expired_signature", "trusted_signature", "external_origin", "invalid_bound")}
            write_json(base / "validation" / "security_checks.json", status)
            expected = {"no_signature": 401, "expired_signature": 401, "trusted_signature": 200, "external_origin": 403, "invalid_bound": 422}
            record("T24", "API validity and unauthorized administration", "Reject unauthorized, expired and replayed requests",
                   "Signed dry-run preview and endpoint bounds", "N/A", "Timestamp window ±30 s", "N/A", "N/A",
                   "Reject duplicate signature within the window", status, time.perf_counter() - now,
                   "PASS" if main_negative_checks == expected and status["identical_replay"] == 401 else "FAIL",
                   "In-window replay accepted" if status["identical_replay"] != 401 else "")
        now = time.perf_counter()
        sandbox = destination / "pid-check"
        (sandbox / "logs").mkdir(parents=True)
        shutil.copy(ROOT / "stop_netaegis.sh", sandbox)
        unrelated = subprocess.Popen(["sleep", "15"], cwd=sandbox)
        try:
            (sandbox / "logs/netaegis.pid").write_text(str(unrelated.pid) + "\n")
            stopped = subprocess.run(["bash", "stop_netaegis.sh"], cwd=sandbox, text=True, capture_output=True, timeout=5)
            unrelated_alive = unrelated.poll() is None
        finally:
            unrelated.terminate()
            unrelated.wait(timeout=5)
        clean = not app.state.runtime.sniffer.is_running
        record("T25", "Runtime shutdown and PID negative validation", "Keep unrelated process alive",
               "Owned sleep process and temporary PID file", "N/A", "N/A", "N/A", "Worker stops",
               "Unrelated process untouched", {"sniffer_stopped": clean, "unrelated_alive": unrelated_alive, "exit": stopped.returncode},
               time.perf_counter() - now, "PASS" if clean and unrelated_alive and stopped.returncode == 1 else "FAIL")

    browser = read_json(base / "validation" / "browser_results.json")
    capture = read_json(base / "validation" / "network_results.json")
    record("T20", "Backend restart and WebSocket reconnection", "A real client reconnects",
           "Chromium offline dashboard", "Observed and rendered stream", "N/A", "Rendered simulated threat",
           "State ties to backend", "Dry-run", browser, browser.get("elapsed_seconds"),
           browser.get("status", "BLOCKED"), browser.get("error", ""))
    record("T22", "Isolated live capture", "Ordinary TCP, UDP and ICMP",
           "Two disposable namespaces and private veth pair", "Observe three transports", "Interface counters",
           "Protocol extraction", "Runtime remains responsive", "Dry-run adapter", capture.get("capture", {}),
           capture.get("elapsed_seconds"), capture.get("capture", {}).get("status", "BLOCKED"),
           capture.get("error", ""))
    enforcement = capture.get("enforcement", {})
    record("T23", "NetAegis-issued isolated live enforcement", "Selected test client blocked and then restored",
           "Private isolated client; independent scoped kernel rule", "Local ordinary connections", "N/A",
           "N/A", "Preserve target validation", "Verify application-issued rule",
           enforcement, capture.get("elapsed_seconds"), enforcement.get("application_live_enforcement", "BLOCKED"),
           enforcement.get("application_reason", "Authorization or permitted target unavailable"))
    rows.sort(key=lambda row: row["scenario_id"])
    write_csv(base / "validation" / "TEST_MATRIX.csv", rows)
    return rows
