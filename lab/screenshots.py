"""Render a saved measured observation using the production SOC app on disposable loopback."""

import argparse
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from tests.browser_smoke import Browser, free_port, request, until
from validation.common import settings_for, write_json


class LocalChromium(Browser):
    def __init__(self, endpoint):
        result = request(endpoint + "/session", {"capabilities": {"alwaysMatch": {
            "browserName": "chrome",
            "pageLoadStrategy": "none",
            "goog:chromeOptions": {
                "binary": shutil.which("chromium"),
                "args": ["--headless", "--no-sandbox", "--no-zygote", "--single-process",
                         "--disable-dev-shm-usage", "--disable-background-networking",
                         "--disable-gpu", "--no-proxy-server", "--window-size=1600,1000"],
            },
        }}}, timeout=45)
        self.base = endpoint + "/session/" + result["value"]["sessionId"]

    def command(self, path, payload=None):
        return request(self.base + path, payload, timeout=30)["value"]


def evidence_app(path, folder, port=8000):
    from config.logging_config import configure_logging

    os.environ.update(DATABASE_PATH=str(folder / "module.db"), PACKET_CAPTURE_ENABLED="false",
                      FIREWALL_MODE="dry_run", APP_HOST="127.0.0.1", SIMULATION_ENABLED="false")
    configure_logging("WARNING", folder / "logs")
    from main import create_app

    evidence = json.loads(path.read_text())
    app = create_app(settings_for(folder, app_port=port, simulation_enabled=False,
                                  network_interface=evidence["sniffer"]["interface"]))
    runtime = app.state.runtime
    snapshot = evidence["snapshot"]
    runtime._latest_snapshot = snapshot
    runtime.host_resources = snapshot["host_resources"]
    runtime.guardian.last_status = snapshot["guardian"]
    runtime.guardian.guardian_state = snapshot["guardian"]["guardian_state"]
    runtime._topology_nodes = {node["ip"]: node | {"last_seen": time.time()}
                               for node in snapshot["topology"]["nodes"]}
    # Restore display data from the saved observation. The capture worker stays stopped.
    runtime.sniffer._captured_packets = evidence["sniffer"]["captured_packets"]
    runtime.sniffer._dropped_packets = evidence["sniffer"]["dropped_packets"]
    threat = snapshot["threat"]
    if threat["status"] != "NORMAL":
        runtime.event_repo.upsert_incident(
            threat["event_id"], threat["timestamp"], threat["attack_type"], threat["risk_score"],
            threat["confidence"], threat["source_ip"], threat["protocol"], threat["status"],
            simulation_mode=threat["simulation_mode"], details={"evidence": snapshot["evidence"]},
        )
    return app


def serve(path, folder, port):
    import uvicorn

    uvicorn.run(evidence_app(path, folder, port), host="127.0.0.1", port=port, lifespan="off", log_level="info")


def verify_api(out):
    from fastapi.testclient import TestClient

    path = out / "dashboard_observation.json"
    evidence = json.loads(path.read_text())["snapshot"]
    with tempfile.TemporaryDirectory(prefix="netaegis-soc-api-") as temp:
        client = TestClient(evidence_app(path, Path(temp)))
        response = client.get("/api/overview")
        response.raise_for_status()
        overview = response.json()
        assert overview["traffic"]["pps"] == evidence["traffic"]["pps"]
        assert overview["input_mode"] == evidence["input_mode"]
        assert overview["capture_active"] is False
        assert overview["mitigation"]["firewall_mode"] == "dry_run"
        assert overview["traffic"]["source_ip_distribution"] == evidence["traffic"]["source_ip_distribution"]
        assert overview["detectors"] == evidence["detectors"]
        assert overview["guardian"]["dai_components"] == evidence["guardian"]["dai_components"]
        assert client.get("/").status_code == client.get("/static/js/dashboard.js").status_code == 200
    return {"status": "PASS", "input_mode": overview["input_mode"], "pps": overview["traffic"]["pps"],
            "capture_active": overview["capture_active"], "firewall_mode": overview["mitigation"]["firewall_mode"]}


def take(out):
    if not all(shutil.which(item) for item in ("chromium", "chromedriver")):
        raise RuntimeError("Chromium and ChromeDriver are required")
    path = out / "dashboard_observation.json"
    with tempfile.TemporaryDirectory(prefix="netaegis-lab-dashboard-") as temp:
        directory = Path(temp)
        port, drive = free_port(), free_port()
        app_url = f"http://127.0.0.1:{port}"
        driver_url = f"http://127.0.0.1:{drive}"
        with (directory / "browser.log").open("w+") as logs, subprocess.Popen(
            [sys.executable, "-m", "lab.screenshots", str(out), "--serve", str(directory), "--port", str(port)],
            stdout=logs, stderr=logs,
        ) as server, subprocess.Popen(
            ["chromedriver", f"--port={drive}", "--allowed-ips=127.0.0.1"], stdout=logs, stderr=logs,
        ) as driver:
            stage = "waiting for production dashboard"
            try:
                until(lambda: request(app_url + "/api/health")["status"] == "HEALTHY",
                      "Dashboard did not become ready", seconds=35)
                stage = "waiting for ChromeDriver"
                until(lambda: request(driver_url + "/status"), "ChromeDriver did not become ready")
                stage = "opening Chromium"
                browser = LocalChromium(driver_url)
                try:
                    stage = "loading dashboard"
                    browser.command("/url", {"url": app_url})
                    until(lambda: browser.text("#system") == "ONLINE", "SOC did not load", seconds=35)
                    stage = "checking displayed observation"
                    evidence = json.loads(path.read_text())
                    real = evidence["snapshot"]["traffic"]["pps"]
                    actual = float(browser.text("#pps").replace(",", ""))
                    origin = evidence["snapshot"]["input_mode"]
                    expected = {"randomized_synthetic": "RANDOMIZED SYNTHETIC EVALUATION",
                                "offline_pcap": "OFFLINE PCAP ANALYSIS",
                                "live_capture": "LIVE CAPTURE STOPPED"}[origin]
                    assert browser.text("#mode") == expected
                    assert abs(actual - real) < .051, (actual, real)
                    assert "dry run" in browser.text("#traffic").lower()
                    stage = "capturing dashboard screenshot"
                    (out / "dashboard.png").write_bytes(base64.b64decode(browser.command("/screenshot")))
                    return {"status": "PASS", "window_start": evidence["window_start"],
                            "shown_pps": actual, "measured_pps": real, "mode": expected,
                            "basis": "Production SOC rendering a saved measured observation"}
                finally:
                    browser.close()
            except Exception as error:
                logs.seek(0)
                return {"status": "FAIL", "stage": stage, "error": repr(error), "log": logs.read()[-6000:]}
            finally:
                for child in (driver, server):
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("--serve", type=Path)
    cli.add_argument("--port", type=int)
    cli.add_argument("--verify-api", action="store_true")
    args = cli.parse_args()
    if args.serve:
        serve(args.output / "dashboard_observation.json", args.serve, args.port)
    elif args.verify_api:
        verification = verify_api(args.output)
        write_json(args.output / "dashboard_api_verification.json", verification)
        print(json.dumps(verification, indent=2))
    else:
        try:
            result = take(args.output)
        except (RuntimeError, OSError) as error:
            result = {"status": "BLOCKED", "error": str(error)}
        write_json(args.output / "browser_results.json", result)
        print(json.dumps(result, indent=2))
        raise SystemExit(result["status"] != "PASS")
