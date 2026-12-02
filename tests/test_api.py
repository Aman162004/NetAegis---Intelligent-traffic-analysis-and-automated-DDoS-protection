"""FastAPI backend endpoint tests covering health, simulation, mitigation, evidence, and reports."""

from fastapi.testclient import TestClient

from config.settings import get_settings
from main import create_app


def _test_client(tmp_path):
    settings = get_settings().model_copy(
        update={
            "database_path": tmp_path / "test_api.db",
            "reports_dir": tmp_path / "reports",
            "pcap_dir": tmp_path / "pcaps",
            "logs_dir": tmp_path / "logs",
            "simulation_enabled": True,
        }
    )
    app = create_app(settings=settings)
    return TestClient(app)


def test_health_and_dashboard_endpoints(tmp_path):
    with _test_client(tmp_path) as client:
        home = client.get("/")
        assert home.status_code == 200

        health = client.get("/api/health")
        assert health.status_code == 200
        body = health.json()
        assert body["status"] == "HEALTHY"
        assert body["database"]["connected"] is True
        assert body["firewall_mode"] == "dry_run"
        assert "NOT CONFIGURED" in body["ml_model"]["status_text"]


def test_simulation_to_incidents_reports_and_unblock_flow(tmp_path):
    with _test_client(tmp_path) as client:
        sim = client.post(
            "/api/simulation/start",
            json={"scenario": "syn_flood", "duration_seconds": 1, "intensity": 2},
        )
        assert sim.status_code == 200
        assert sim.json()["simulation_mode"] is True

        incidents = client.get("/api/incidents").json()
        assert incidents["total"] >= 1
        event_id = incidents["items"][0]["event_id"]

        ev = client.get(f"/api/evidence/{event_id}")
        assert ev.status_code == 200

        rep = client.get(f"/api/reports/{event_id}")
        assert rep.status_code == 200
        assert rep.json()["incident_summary"]["incident_id"] == event_id

        dry_mit = client.post(
            "/api/mitigation/dry-run",
            json={
                "source_ip": "198.51.100.77",
                "attack_type": "TCP_SYN_FLOOD_SUSPECTED",
                "risk_score": 82.0,
                "confidence": 0.9,
                "pps": 250.0,
            },
        )
        assert dry_mit.status_code == 200

        unconf = client.post(
            "/api/mitigation/unblock",
            json={"ip": "198.51.100.77", "confirmed": False},
        )
        assert unconf.status_code == 400

        conf = client.post(
            "/api/mitigation/unblock",
            json={"ip": "198.51.100.77", "confirmed": True},
        )
        assert conf.status_code == 200
        assert conf.json()["success"] is True
