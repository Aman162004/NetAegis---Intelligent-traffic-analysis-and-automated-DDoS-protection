"""Regression coverage for SOC telemetry, authorization and simulated recovery."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from config.settings import Settings
from main import create_app


def settings_for(root: Path, **overrides) -> Settings:
    return Settings(
        database_path=root / "test.db",
        logs_dir=root / "logs",
        pcap_dir=root / "pcap",
        reports_dir=root / "reports",
        **overrides,
    )


def test_health_websocket_fanout_and_synthetic_recovery(tmp_path):
    settings = settings_for(tmp_path, pcap_enabled=True)
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/overview").json()["detection_status"] == "READY"
        with client.websocket_connect("/ws/dashboard") as first, client.websocket_connect("/ws/dashboard") as second:
            for socket in (first, second):
                assert socket.receive_json()["schema_version"] == 1
            normal = client.post("/api/simulation/start", json={"scenario": "normal", "duration_seconds": 1})
            assert normal.json()["initial_result"]["attack_type"] == "NORMAL_TRAFFIC"
            for socket in (first, second):
                assert socket.receive_json()["data"]["traffic"]["total_packets"] > 0
                assert socket.receive_json()["event_type"] == "simulation_update"
            guarded = client.post("/api/simulation/start", json={"scenario": "high_workload", "duration_seconds": 1, "intensity": 2})
            assert guarded.json()["initial_result"]["guardian_state"] == "GUARDED"
            for socket in (first, second):
                frame = socket.receive_json()
                assert frame["event_type"] == "guardian_state_changed"
                assert frame["timestamp"].endswith("+00:00")
                assert frame["data"]["previous_state"] == "NORMAL"
            before = client.get("/api/guardian/status").json()
            after = client.get("/api/guardian/status").json()
            assert before["evaluated_at"] == after["evaluated_at"]
            assert before["guardian_state"] == "GUARDED"
            assert len(before["dai_weights"]) == 6
            recovery = client.post("/api/simulation/start", json={"scenario": "recovery", "duration_seconds": 3})
            assert recovery.json()["initial_result"]["guardian_state"] == "RECOVERY"
        incidents = client.get("/api/incidents").json()
        assert incidents["total"] > 0
        incident = incidents["items"][0]
        assert incident["details"]["dai_at_detection"] >= 70
        assert incident["details"]["mitigation"]["action"] != "MONITOR"
        assert incident["details"]["evidence"]["pcap"]["status"] in {"SIMULATION_METADATA_ONLY", "SKIPPED_SAMPLING"}
        assert incident["details"]["evidence"]["pcap"]["file"] is None
        assert client.get("/api/analytics").json()["performance"]["labeled_evaluation"]["samples"] >= 2

    with TestClient(create_app(settings)) as client:
        evidence = client.get(f"/api/evidence/{incident['event_id']}").json()["evidence"]
        assert evidence["dai_at_detection"] >= 70
        assert evidence["pcap"]["available"] is False
        history = client.get("/api/traffic/history").json()["items"]
        assert history and history[0]["syn_count"] is not None


def test_mutations_and_websocket_reject_untrusted_origins(tmp_path):
    with TestClient(create_app(settings_for(tmp_path, hmac_secret="test-only-secret"))) as client:
        assert "hmac_secret" not in client.get("/api/settings").json()
        assert client.post("/api/simulation/start", json={}).status_code == 401
        assert client.post("/api/simulation/start", json={}, headers={"Origin": "https://untrusted.invalid"}).status_code == 403
        assert client.get("/api/evidence/absent/pcap").status_code == 401
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/dashboard", headers={"Origin": "https://untrusted.invalid"}):
                pass
    with pytest.raises(ValueError, match="explicit authorization"):
        settings_for(tmp_path, firewall_mode="live")


def test_policy_preview_does_not_consume_persistence(tmp_path):
    app = create_app(settings_for(tmp_path))
    payload = {"source_ip": "198.51.100.77", "risk_score": 90, "confidence": 0.9}
    with TestClient(app) as client:
        for _ in range(3):
            result = client.post("/api/mitigation/dry-run", json=payload)
            assert result.json()["action"] == "RATE_LIMIT"
        assert client.get("/api/mitigation").json()["active_blocks"] == []
        assert client.get("/api/events").json()["audit_events"][0]["event_type"] == "MITIGATION_PREVIEW"


def test_completed_pcap_access_requires_path_bound_operator_signature(tmp_path):
    import hashlib
    import hmac
    import struct
    import time

    secret = "test-pcap-key"
    app = create_app(settings_for(tmp_path, hmac_secret=secret))
    runtime = app.state.runtime
    capture = runtime.settings.pcap_dir / "incident_test.pcap"
    content = bytes.fromhex("d4c3b2a1") + bytes(20) + struct.pack("<IIII", 0, 0, 1, 1) + b"x"
    capture.write_bytes(content)
    runtime.event_repo.upsert_incident(
        "test-pcap", "2026-11-30T01:02:03+00:00", "TEST_INCIDENT",
        80, 0.9, "198.51.100.8", "TCP", "CONFIRMED_ATTACK",
        details={"evidence": {"pcap": {"file": str(capture), "incident_id": "test-pcap"}}},
    )
    with TestClient(app) as client:
        path = "/api/evidence/test-pcap/pcap"
        assert client.get(path).status_code == 401
        nonce = str(time.time_ns() // 1_000_000)
        signature = hmac.new(secret.encode(), f"{nonce}:GET:{path}".encode(), hashlib.sha256).hexdigest()
        headers = {"X-NetAegis-Timestamp": nonce, "X-NetAegis-Signature": signature}
        evidence = client.get("/api/evidence/test-pcap").json()["evidence"]["pcap"]
        assert evidence["available"] is True
        assert evidence["file"] == capture.name
        assert client.get(path, headers=headers).content == content
        assert client.get("/api/evidence/another/pcap", headers=headers).status_code == 401
        capture.write_bytes(content[:-1])
        assert client.get(path, headers=headers).status_code == 404


@pytest.mark.parametrize("scenario", ["syn_flood", "udp_flood", "icmp_flood", "distributed", "volumetric_spike", "mixed"])
def test_scenario_windows_are_recorded_as_synthetic(tmp_path, scenario):
    from simulation.traffic_simulator import TrafficSimulator

    runtime = create_app(settings_for(tmp_path)).state.runtime
    snapshot = TrafficSimulator(runtime).run_step(scenario, intensity=3)
    assert snapshot["traffic"]["simulation_mode"] is True
    assert snapshot["traffic"]["total_packets"] > 0
    assert snapshot["traffic"]["source_entropy"] >= 0
    assert len(snapshot["detectors"]) == 5
    assert snapshot["mitigation"]["mode"] == "dry_run"
    assert runtime.traffic_repo.get_latest_traffic()["simulation_mode"] is True
