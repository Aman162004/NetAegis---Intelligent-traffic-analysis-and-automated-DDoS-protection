"""Exercise the offline SOC in local Chromium using ChromeDriver's WebDriver API."""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def request(url: str, payload=None, method=None, timeout=8):
    options = {}
    if payload is not None:
        options = {"data": json.dumps(payload).encode(), "headers": {"Content-Type": "application/json"}}
    with urlopen(Request(url, method=method, **options), timeout=timeout) as response:
        return json.load(response)


def until(check, message: str, seconds: int = 12):
    end = time.monotonic() + seconds
    last_error = None
    while time.monotonic() < end:
        try:
            if result := check():
                return result
        except (URLError, HTTPError) as error:
            last_error = error
        time.sleep(0.12)
    raise AssertionError(message) from last_error


class Browser:
    def __init__(self, endpoint: str) -> None:
        chromium = shutil.which("chromium")
        result = request(endpoint + "/session", {
            "capabilities": {"alwaysMatch": {
                "browserName": "chrome",
                "goog:chromeOptions": {
                    "binary": chromium,
                    "args": ["--headless", "--no-sandbox", "--disable-dev-shm-usage", "--disable-background-networking", "--disable-gpu", "--remote-debugging-pipe"],
                },
                "goog:loggingPrefs": {"browser": "ALL"},
            }},
        }, timeout=35)
        self.base = endpoint + "/session/" + result["value"]["sessionId"]

    def command(self, path: str, payload=None):
        return request(self.base + path, payload)["value"]

    def execute(self, script: str, *args):
        return self.command("/execute/sync", {"script": script, "args": args})

    def text(self, selector: str) -> str:
        return self.execute("return document.querySelector(arguments[0])?.textContent || ''", selector)

    def click(self, selector: str) -> None:
        assert self.execute("""
            const control = document.querySelector(arguments[0]);
            if (!control || control.disabled || !control.getClientRects().length) return false;
            control.click();
            return true;
        """, selector), f"Unable to click {selector}"

    def change(self, selector: str, value: str) -> None:
        assert self.execute("""
            const field = document.querySelector(arguments[0]);
            if (!field) return false;
            field.value = arguments[1];
            field.dispatchEvent(new Event('change', {bubbles: true}));
            return field.value === arguments[1];
        """, selector, value)

    def close(self) -> None:
        request(self.base, method="DELETE")


def exercise(browser: Browser, app_url: str, start, stop) -> None:
    browser.command("/url", {"url": app_url})
    until(lambda: "ONLINE" == browser.text("#system"), "Dashboard failed to load")
    until(lambda: "CONNECTED" in browser.text("#connection"), "WebSocket connection failed")
    assert "No incidents" in browser.text("#incident-rows")
    for width, height in ((1920, 1080), (1600, 900), (1366, 768), (390, 844)):
        browser.command("/window/rect", {"width": width, "height": height})
        assert browser.execute("return document.documentElement.scrollWidth <= innerWidth"), f"Horizontal overflow at {width}px"
        if width > 1000:
            # ChromeDriver includes browser window decorations in the requested height.
            size = browser.execute("return [innerWidth, innerHeight, document.documentElement.scrollHeight, [...document.querySelectorAll('.soc .panel:not([hidden])')].map(node => [node.className, node.offsetHeight])]")
            if size[2] > size[1] + 65:
                if screenshot := os.getenv("NETAEGIS_TEST_SCREENSHOT"):
                    Path(screenshot).write_bytes(base64.b64decode(browser.command("/screenshot")))
                raise AssertionError(f"SOC requires excess scrolling at {width}px: {size}")
    browser.command("/window/rect", {"width": 1600, "height": 900})

    browser.click("nav a[href='#simulation']")
    until(lambda: "High Defensive Workload" in browser.text("#scenario"), "Scenario list unavailable")
    browser.change("#scenario", "high_workload")
    browser.change("[name=duration_seconds]", "5")
    browser.click("#sim-start")
    until(lambda: "Running" in browser.text("#sim-status"), "Simulation failed to start")
    browser.click("[data-sim=pause]")
    until(lambda: "Paused" in browser.text("#sim-status"), "Simulation did not pause")
    browser.click("[data-sim=resume]")
    until(lambda: "Running" in browser.text("#sim-status"), "Simulation did not resume")
    browser.click("[data-sim=stop]")
    until(lambda: "Ended" in browser.text("#sim-status"), "Simulation did not stop")
    assert "Generated metadata events" in browser.text("#experiment")

    browser.click("nav a[href='#soc']")
    until(lambda: browser.text("#pps") not in ("", "0", "—"), "Traffic was not rendered")
    until(lambda: browser.execute("return !!document.querySelector('.node.suspicious')"), "Topology had no observed suspicious node")
    browser.click(".node.suspicious")
    assert "Simulation" in browser.text("#node-detail")
    browser.click("#pause-chart")
    assert browser.text("#pause-chart") == "Resume"
    browser.click("#clear-chart")
    assert "No samples" in browser.text("#chart-tooltip")
    browser.click("#load-history")
    until(lambda: "inspect a sample" in browser.text("#chart-tooltip"), "Historical chart was empty")
    browser.change("#incident-filter", "Blocked")
    until(lambda: "No incidents" in browser.text("#incident-rows"), "Blocked filter did not produce expected empty state")
    browser.change("#incident-filter", "")
    until(lambda: browser.execute("return !!document.querySelector('#incident-rows button')"), "No recorded incident in dashboard")
    browser.click("#incident-rows button")
    until(lambda: "DAI at detection" in browser.text("#incident-detail"), "Incident detail did not render")
    assert "Export JSON report" in browser.text("#incident-detail")

    browser.click("nav a[href='#guardian']")
    until(lambda: len(browser.execute("return [...document.querySelectorAll('#dai-components progress')]")) == 6, "DAI inputs missing")
    until(lambda: "GUARDED" in browser.text("#decisions"), "Guardian transition missing")
    if screenshot := os.getenv("NETAEGIS_TEST_SCREENSHOT"):
        browser.click("nav a[href='#soc']")
        until(lambda: browser.execute("return document.querySelector('#workspace').classList.contains('soc')"), "SOC view did not open")
        Path(screenshot).write_bytes(base64.b64decode(browser.command("/screenshot")))

    stop()
    until(lambda: "RECONNECTING" in browser.text("#connection"), "Browser did not detect disconnect")
    start()
    until(lambda: "CONNECTED" in browser.text("#connection"), "Browser did not reconnect")
    until(lambda: browser.text("#system") == "ONLINE", "Backend status did not recover")

    browser.click("nav a[href='#soc']")
    until(lambda: "AWAITING DATA" in browser.text("#observation-status"), "Idle dashboard should have no observation")
    for scenario, intensity, label, tone, color in (
        ("normal", 1, "SAFE", "safe", "rgb(0, 229, 155)"),
        ("udp_flood", 2, "SUSPICIOUS", "suspicious", "rgb(255, 176, 32)"),
        ("volumetric_spike", 10, "DANGER", "danger", "rgb(255, 101, 123)"),
        ("normal", 1, "SAFE", "safe", "rgb(0, 229, 155)"),
    ):
        # Give the previous sample and its status frame time to clear the broadcast rate limit.
        time.sleep(2.1)
        request(app_url + "/api/simulation/start", {"scenario": scenario, "duration_seconds": 1, "intensity": intensity})
        until(lambda: browser.text("#observation-status") == "OBSERVATION · " + label,
              f"The observation didn't update to {label}", seconds=4)
        assert browser.execute("""
            const [tone, color] = arguments;
            const heading = document.querySelector('.investigation h2');
            return getComputedStyle(heading).color === color &&
                !!document.querySelector('.node[data-tone="' + tone + '"]');
        """, tone, color), f"Missing {tone} colors in the panel or topology"
        if tone == "danger":
            assert browser.execute("return !!document.querySelector('#incident-rows tr[data-tone=danger]')")

    errors = [
        entry["message"] for entry in browser.command("/log", {"type": "browser"})
        if entry["level"] == "SEVERE" and ("Uncaught" in entry["message"] or "Content Security Policy" in entry["message"])
    ]
    assert not errors, errors


def main() -> None:
    if not shutil.which("chromedriver") or not shutil.which("chromium"):
        raise SystemExit("Install chromium and chromium-driver before running the browser smoke test.")
    with TemporaryDirectory(prefix="netaegis-browser-") as directory:
        app_port = free_port()
        app_url = f"http://127.0.0.1:{app_port}"
        env = {
            **os.environ, "APP_PORT": str(app_port), "APP_HOST": "127.0.0.1", "CORS_ORIGINS": app_url,
            "DATABASE_PATH": str(Path(directory) / "browser.db"), "HMAC_SECRET": "",
            "HTTP_PROXY": "", "HTTPS_PROXY": "", "NO_PROXY": "127.0.0.1",
        }
        def start():
            subprocess.run(["./run_demo.sh"], cwd=ROOT, env=env, check=True, timeout=25)

        def stop():
            subprocess.run(["./stop_netaegis.sh"], cwd=ROOT, check=True, timeout=25)

        driver_port = free_port()
        endpoint = f"http://127.0.0.1:{driver_port}"
        start()
        try:
            with subprocess.Popen(
                ["chromedriver", f"--port={driver_port}", "--allowed-ips=127.0.0.1",
                 *(["--verbose", f"--log-path={os.environ['NETAEGIS_CHROMEDRIVER_LOG']}"] if os.getenv("NETAEGIS_CHROMEDRIVER_LOG") else [])],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ) as driver:
                try:
                    until(lambda: request(endpoint + "/status"), "ChromeDriver unavailable")
                    browser = Browser(endpoint)
                    try:
                        exercise(browser, app_url, start, stop)
                    finally:
                        browser.close()
                finally:
                    driver.terminate()
                    driver.wait(timeout=8)
        finally:
            stop()
    print("Chromium SOC smoke passed at desktop and mobile sizes, including backend restart.")


if __name__ == "__main__":
    main()
