"""Cross-check actual browser output against the test server on private loopback."""
from __future__ import annotations

import base64
from contextlib import contextmanager
import json
import math
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys
import tempfile
import time

from websockets.sync.client import connect

from tests.browser_smoke import Browser, exercise, free_port, request, until
from validation.common import ARTIFACTS, write_csv, write_json


@contextmanager
def test_server(directory: Path, port: int):
    with (directory / "server.log").open("ab") as logs:
        process = subprocess.Popen(
            [sys.executable, "-m", "validation.serve", "--directory", str(directory), "--port", str(port)],
            stdout=logs, stderr=logs,
        )
        try:
            url = f"http://127.0.0.1:{port}"
            until(lambda: request(url + "/api/health")["status"] == "HEALTHY", "Isolated FastAPI not healthy")
            yield url
        finally:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def screenshot(browser, output, name):
    (output / f"{name}.png").write_bytes(base64.b64decode(browser.command("/screenshot")))


def fields(browser, selector):
    return browser.execute("""
      const [keys, values] = ['dt', 'dd'].map(tag => [...document.querySelectorAll(arguments[0] + ' ' + tag)]);
      return Object.fromEntries(keys.map((item, index) => [item.textContent, values[index].textContent]));
    """, selector)


def scalar(text):
    return float(text.partition(" ")[0].replace(",", ""))


def run(base: Path) -> dict:
    screenshots = base / "screenshots"
    screenshots.mkdir(parents=True, exist_ok=True)
    validation = base / "validation"
    if not all(shutil.which(binary) for binary in ("chromedriver", "chromium")):
        status = {"status": "BLOCKED", "reason": "Chromium or ChromeDriver unavailable"}
        write_json(validation / "browser_results.json", status)
        return status
    started = time.perf_counter()
    rows = []
    data = {"status": "FAIL", "checks": [], "screenshots": [], "layouts": []}
    with tempfile.TemporaryDirectory(prefix="netaegis-browser-validation-") as temp:
        directory = Path(temp)
        port, driver_port = free_port(), free_port()
        url = f"http://127.0.0.1:{port}"
        driver_url = f"http://127.0.0.1:{driver_port}"
        server = None
        shutdown_codes = []

        def start():
            nonlocal server
            assert server is None
            server = test_server(directory, port)
            server.__enter__()

        def stop():
            nonlocal server
            if server:
                server.__exit__(None, None, None)
                shutdown_codes.append("terminated owned process")
                server = None

        def measured(label, operation):
            start_time = time.perf_counter_ns()
            value = operation()
            rows.append({"operation": label, "latency_ms": (time.perf_counter_ns() - start_time) / 1e6})
            return value

        def flag(name, condition):
            data["checks"].append({"name": name, "status": "PASS" if condition else "FAIL"})
            if not condition:
                raise AssertionError(name)

        start()
        driver = subprocess.Popen(["chromedriver", f"--port={driver_port}", "--allowed-ips=127.0.0.1"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            until(lambda: request(driver_url + "/status"), "ChromeDriver not ready")
            browser = Browser(driver_url)
            try:
                browser.command("/url", {"url": url})
                until(lambda: browser.text("#system") == "ONLINE", "Dashboard not initialized")
                browser.command("/window/rect", {"width": 1600, "height": 900})
                data["health"] = request(url + "/api/health")
                flag("Normal startup", data["health"]["guardian"]["state"] == "NORMAL")
                screenshot(browser, screenshots, "normal_state")
                data["screenshots"].append("normal_state")
                for width, height in ((1920, 1080), (1600, 900), (1366, 768), (1280, 720), (390, 844)):
                    browser.command("/goog/cdp/execute", {"cmd": "Emulation.setDeviceMetricsOverride",
                                     "params": {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False}})
                    until(lambda: browser.execute("return innerWidth") == width, "Requested viewport not applied")
                    actual = browser.execute("return [innerWidth, innerHeight, document.documentElement.scrollWidth, document.documentElement.scrollHeight]")
                    ok = actual[2] <= width and (width < 900 or actual[3] <= height + 65)
                    data["layouts"].append({"width": width, "height": height, "actual": actual, "status": "PASS" if ok else "FAIL"})
                browser.command("/goog/cdp/execute", {"cmd": "Emulation.clearDeviceMetricsOverride", "params": {}})

                # Run the pre-existing click-through including restart before the extra comparison.
                stop()
                start()
                exercise(browser, url, start, stop)
                data["previous_smoke"] = "PASS"
                data["stage"] = "dashboard cross-check after verified reconnection"
                browser.execute("location.hash = '#soc'")
                until(lambda: browser.execute(
                    "return document.querySelector('#workspace').classList.contains('soc')"),
                    "SOC did not open after the verified restart")
                until(lambda: "CONNECTED" in browser.text("#connection"), "Dashboard stream unavailable")

                def start_scenario(name, intensity, duration):
                    return request(url + "/api/simulation/start",
                                   {"scenario": name, "intensity": intensity, "duration_seconds": duration})

                data["stage"] = "independent WebSocket client"
                ws_url = url.replace("http://", "ws://") + "/ws/dashboard"
                with connect(ws_url, open_timeout=8, proxy=None) as websocket:
                    initial = json.loads(websocket.recv(timeout=8))
                    flag("Initial schema version", initial["schema_version"] == 1)
                    start_time = time.perf_counter_ns()
                    first = start_scenario("syn_flood", 7, 1)
                    for _ in range(6):
                        frame = json.loads(websocket.recv(timeout=6))
                        if frame.get("data", {}).get("traffic", {}).get("pps", 0) > 0:
                            rows.append({"operation": "simulation_POST_to_WebSocket_frame",
                                         "latency_ms": (time.perf_counter_ns() - start_time) / 1e6})
                            break
                    else:
                        raise AssertionError("Expected actual traffic frame")
                    flag("Detection in stimulated window", first["initial_result"]["attack_type"] != "NORMAL_TRAFFIC")
                    flag("WebSocket UTC and simulation labels", frame["timestamp"].endswith("+00:00") and frame["simulation_mode"])
                data["stage"] = "DOM and API metric agreement"
                traffic = request(url + "/api/traffic/current")["current"]
                until(lambda: browser.text("#pps") not in ("—", "", "0"), "Traffic not displayed")
                flag("Dashboard PPS agrees within display precision", abs(scalar(browser.text("#pps")) - traffic["pps"]) < .06)
                entropy = fields(browser, "#diversity")["Shannon entropy"]
                flag("Dashboard entropy agrees within display precision", abs(scalar(entropy) - traffic["source_entropy"]) < .0006)
                flag("Dashboard source count agrees", scalar(fields(browser, "#diversity")["Unique sources"]) == traffic["unique_src_ips"])
                snapshot = request(url + "/api/overview")
                flag("Topology node count agrees", len(snapshot["topology"]["nodes"]) == browser.execute(
                    "return document.querySelectorAll('#network-nodes .node:not(.host)').length"))
                screenshot(browser, screenshots, "detection_state")
                data["screenshots"].append("detection_state")

                def observe_state(scenario, purpose, expected):
                    result = start_scenario(scenario, 2, 5)
                    actual = result["initial_result"]["guardian_state"]
                    if actual == expected:
                        until(lambda: expected in browser.text("#guardian-status"), "Guardian state display out of sync")
                        screenshot(browser, screenshots, purpose)
                        data["screenshots"].append(purpose)
                    else:
                        data["checks"].append({"name": purpose, "status": "UNOBSERVED", "expected": expected, "actual": actual})
                    request(url + "/api/simulation/stop", payload={}, method="POST")

                data["stage"] = "Guardian state and evidence screenshots"
                observe_state("duplicate_alerts", "guardian_watch", "WATCH")
                guarded = start_scenario("high_workload", 2, 6)
                flag("Real Guardian evaluation entered GUARDED", guarded["initial_result"]["guardian_state"] == "GUARDED")
                until(lambda: "GUARDED" in browser.text("#guardian-status"), "Dashboard did not show GUARDED")
                screenshot(browser, screenshots, "guardian_guarded")
                data["screenshots"].append("guardian_guarded")
                browser.click("nav a[href='#guardian']")
                until(lambda: len(fields(browser, "#guardian-details")) > 4, "Guardian metrics not rendered")
                d = fields(browser, "#guardian-details")
                status = request(url + "/api/guardian/status")
                flag("Guardian state mirrors backend", d["State"] == status["guardian_state"])
                flag("Guardian DAI mirrors backend within precision", abs(scalar(d["DAI"]) - status["dai"]) < .011)
                flag("Guardian component count", browser.execute("return document.querySelectorAll('#dai-components progress').length") == 6)

                request(url + "/api/simulation/stop", payload={}, method="POST")
                browser.click("nav a[href='#mitigation']")
                until(lambda: "dry run" in browser.text("#mitigation-metrics").lower(), "Dry-run label absent")
                screenshot(browser, screenshots, "mitigation_state")
                data["screenshots"].append("mitigation_state")
                browser.click("nav a[href='#soc']")
                observe_state("recovery", "recovery_state", "RECOVERY")
                for _ in range(10):
                    measured("GET /api/health", lambda: request(url + "/api/health"))
                    measured("GET /api/overview", lambda: request(url + "/api/overview"))
                metrics = [row["latency_ms"] for row in rows if row["operation"] == "GET /api/overview"]
                data["median_overview_ms"] = median(metrics)
                data["status"] = "PASS" if all(item["status"] == "PASS" for item in data["layouts"]) else "FAIL"
            finally:
                browser.close()
        except (AssertionError, OSError, ValueError, KeyError) as error:
            data["error"] = f"{type(error).__name__}: {error}"
        finally:
            driver.terminate()
            driver.wait(timeout=8)
            stop()
    data["elapsed_seconds"] = time.perf_counter() - started
    data["server_shutdowns"] = len(shutdown_codes)
    write_json(validation / "browser_results.json", data)
    write_csv(base / "experiments" / "interface_latency.csv", rows, ["operation", "latency_ms"])
    return data


if __name__ == "__main__":
    print(json.dumps(run(ARTIFACTS), indent=2))
