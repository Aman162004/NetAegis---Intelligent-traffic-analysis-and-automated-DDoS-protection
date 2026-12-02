"""Reproduce the safe NetAegis validation suite on disposable resources."""
from __future__ import annotations

import argparse
from collections import Counter
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

import psutil

from validation.common import ARTIFACTS, ROOT, write_json


def health_snapshot() -> dict:
    try:
        with urlopen("http://127.0.0.1:8000/api/health", timeout=1) as response:
            health = json.load(response)
            health.get("database", {}).pop("path", None)
            return health
    except (OSError, ValueError) as error:
        return {"status": "UNREACHABLE", "detail": str(error)}


def run(output: Path, repetitions: int, soak_seconds: int, browser: bool) -> int:
    output = output.resolve()
    for folder in ("validation", "experiments", "charts", "screenshots", "reports"):
        (output / folder).mkdir(parents=True, exist_ok=True)
    if sys.version_info < (3, 11):
        raise RuntimeError("Python 3.11 or newer is required")
    versions = {name: importlib.metadata.version(name) for name in
                ("fastapi", "starlette", "uvicorn", "scapy", "pydantic", "psutil", "pytest", "httpx", "websockets")}
    write_json(output / "validation" / "environment.json", {
        "python": platform.python_version(), "platform": platform.platform(),
        "distribution": platform.freedesktop_os_release().get("PRETTY_NAME"),
        "vm_visible_cpu_threads": os.cpu_count(),
        "vm_visible_memory_mib": round(psutil.virtual_memory().total / 2**20, 2),
        "dependencies": versions, "original_dashboard_health": health_snapshot(),
    })
    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="netaegis-validation-") as tmp:
        directory = Path(tmp)
        env = {
            **os.environ, "DATABASE_PATH": str(directory / "initial_module.db"),
            "PACKET_CAPTURE_ENABLED": "false", "FIREWALL_MODE": "dry_run", "PCAP_ENABLED": "false",
            "HMAC_SECRET": "", "APP_HOST": "127.0.0.1", "APP_PORT": "8000",
            "SIMULATION_ENABLED": "true", "GUARDIAN_ENABLED": "true", "ML_ENABLED": "false",
            "PYTHONDONTWRITEBYTECODE": "1", "MPLCONFIGDIR": str(directory / "mpl"),
        }
        os.environ.update(env)
        # Avoid creating test logs inside the deployment directory via main.py's module-level app.
        from config.logging_config import configure_logging
        configure_logging("WARNING", directory / "logs")
        import pytest
        from contextlib import redirect_stdout, redirect_stderr
        from validation.mathematics import run as math_run
        from validation.experiment import run as benchmark
        from validation.scenarios import matrix
        from validation.browser import run as chromium
        from validation.soak import run as soak

        junit = output / "validation" / "pytest.xml"
        pytest_args = ["-q", "-p", "no:cacheprovider", f"--junitxml={junit}", "tests"]
        pytest_start = time.perf_counter()
        with (output / "validation" / "pytest.txt").open("w") as log:
            with redirect_stdout(log), redirect_stderr(log):
                pytest_result = int(pytest.main(pytest_args))
        pytest_duration = time.perf_counter() - pytest_start
        print(f"Regression tests finished with exit {pytest_result}", flush=True)
        rows = math_run(directory, output / "validation")
        print(f"Independent mathematics and packet checks: {len(rows)}", flush=True)
        study = benchmark(output / "experiments", repetitions)
        print(f"Paired experimental windows: {study['raw_windows']}", flush=True)
        if browser:
            browser_result = chromium(output)
        else:
            browser_result = {"status": "SKIPPED", "reason": "Requested no-browser run"}
            write_json(output / "validation" / "browser_results.json", browser_result)
        if soak_seconds:
            soak(soak_seconds, output / "experiments")
        scenarios = matrix(output)
        plotter = shutil.which("python3")
        charts = (
            subprocess.run([plotter, "-m", "validation.charts", str(output)], env=env,
                           cwd=ROOT, text=True, capture_output=True, timeout=40)
            if plotter else None
        )
        chart_status = "PASS" if charts and charts.returncode == 0 else "BLOCKED"
        if charts and charts.returncode:
            print(charts.stderr.strip(), file=sys.stderr)
    summary = {
        "pytest_exit": pytest_result, "pytest_seconds": pytest_duration,
        "reference_checks": dict(Counter(row["status"] for row in rows)),
        "scenario_matrix": dict(Counter(row["status"] for row in scenarios)),
        "browser": browser_result["status"], "charts": chart_status,
        "elapsed_seconds": time.perf_counter() - start,
    }
    write_json(output / "validation" / "RUN_SUMMARY.json", summary)
    from validation.report import reports
    reports(output)
    print(json.dumps(summary, indent=2), flush=True)
    return int(bool(pytest_result or summary["reference_checks"].get("FAIL") or
                    summary["scenario_matrix"].get("FAIL") or browser_result["status"] == "FAIL"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ARTIFACTS)
    parser.add_argument("--repetitions", type=int, default=10)
    parser.add_argument("--soak-seconds", type=int, default=0, help="Optional length from 1 to 1800 seconds")
    parser.add_argument("--skip-browser", action="store_true")
    args = parser.parse_args()
    return run(args.output, args.repetitions, args.soak_seconds, not args.skip_browser)


if __name__ == "__main__":
    sys.exit(main())
