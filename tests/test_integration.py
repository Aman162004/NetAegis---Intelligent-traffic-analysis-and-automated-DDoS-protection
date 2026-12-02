"""End-to-end integration tests across detection, Guardian, mitigation, SQLite, API, and WebSocket."""

from fastapi.testclient import TestClient

from config.settings import get_settings
from core_runtime import NetAegisRuntime
from main import create_app
from simulation.traffic_simulator import TrafficSimulator


def test_full_pipeline_and_websocket_broadcast(tmp_path):
    settings = get_settings().model_copy(
        update={
            "database_path": tmp_path / "integration.db",
            "reports_dir": tmp_path / "reports",
            "pcap_dir": tmp_path / "pcaps",
            "logs_dir": tmp_path / "logs",
            "simulation_enabled": True,
        }
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        with client.websocket_connect("/ws/live") as ws:
            initial_msg = ws.receive_json()
            assert "guardian_state" in initial_msg

            sim_resp = client.post(
                "/api/simulation/start",
                json={"scenario": "high_workload", "duration_seconds": 1, "intensity": 2},
            )
            assert sim_resp.status_code == 200

            ws_update = ws.receive_json()
            assert ws_update["simulation_mode"] is True
            assert ws_update["guardian_state"] == "GUARDED"
            assert ws_update["dai"] >= 70.0

        # Confirm persistence in SQLite and analytics exposure
        g_hist = client.get("/api/guardian/history").json()
        assert g_hist["count"] >= 1

        t_hist = client.get("/api/traffic/history").json()
        assert t_hist["count"] >= 1

        ana = client.get("/api/analytics/summary").json()
        assert ana["attacks"]["total_incident_records"] >= 1


def test_guardian_hysteresis_and_recovery_sequence(tmp_path):
    settings = get_settings().model_copy(
        update={
            "database_path": tmp_path / "recovery.db",
            "reports_dir": tmp_path / "reports",
            "pcap_dir": tmp_path / "pcaps",
            "logs_dir": tmp_path / "logs",
        }
    )
    rt = NetAegisRuntime(settings=settings)
    sim = TrafficSimulator(rt)

    # Normal keeps NORMAL
    s0 = sim.run_step("normal", persist=False)
    assert s0["guardian"]["guardian_state"] == "NORMAL"

    # Moderate alert/queue pressure triggers WATCH
    s1 = rt.process_packets(
        [],
        synthetic_resources={"cpu_percent": 50.0, "memory_percent": 50.0, "disk_percent": 20.0, "pcap_storage_mb": 50.0},
        synthetic_workload={"alert_rate": 7.0, "queue_size": 500.0, "firewall_rate": 0.5, "evidence_storage_mb": 50.0},
        persist=False,
    )
    assert s1["guardian"]["guardian_state"] == "WATCH"

    # Hysteresis: DAI between 30 and 40 holds WATCH instead of oscillating
    s_hyst = rt.process_packets(
        [],
        synthetic_resources={"cpu_percent": 40.0, "memory_percent": 40.0, "disk_percent": 20.0, "pcap_storage_mb": 50.0},
        synthetic_workload={"alert_rate": 4.0, "queue_size": 450.0, "firewall_rate": 0.4, "evidence_storage_mb": 50.0},
        persist=False,
    )
    assert s_hyst["guardian"]["guardian_state"] == "WATCH"

    # High workload triggers GUARDED
    s2 = sim.run_step("high_workload", persist=False)
    assert s2["guardian"]["guardian_state"] == "GUARDED"

    # Sustained low load enters RECOVERY and then returns to NORMAL after 3 stable windows
    r1 = sim.run_step("recovery", persist=False)
    r2 = sim.run_step("recovery", persist=False)
    r3 = sim.run_step("recovery", persist=False)
    assert r1["guardian"]["guardian_state"] == "RECOVERY"
    assert r2["guardian"]["guardian_state"] == "RECOVERY"
    assert r3["guardian"]["guardian_state"] == "NORMAL"
