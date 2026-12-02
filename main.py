"""Central FastAPI application and CLI entry point for NetAegis."""

from __future__ import annotations

import argparse
import asyncio
import json
import fcntl
import subprocess
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from starlette.middleware.trustedhost import TrustedHostMiddleware
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from config.logging_config import get_logger
from config.settings import Settings, get_settings
from core_runtime import NetAegisRuntime
from dashboard.routes import build_api_router
from simulation.demo_runner import run_demo
from simulation.traffic_simulator import TrafficSimulator

logger = get_logger("main")

STATIC_DIR = Path(__file__).resolve().parent / "dashboard" / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory creating a fully wired NetAegis FastAPI instance."""
    cfg = settings or get_settings()
    runtime = NetAegisRuntime(settings=Settings.model_validate(cfg.model_dump()))

    async def _background_monitor() -> None:
        while not runtime._shutdown.is_set():
            try:
                await asyncio.wait_for(runtime._shutdown.wait(), timeout=1.0)
                break
            except TimeoutError:
                pass
            try:
                await runtime.monitor_tick()
            except Exception as exc:
                runtime._last_monitor_error = type(exc).__name__
                logger.exception("Monitor tick failed")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
        lock_file = None
        if cfg.packet_capture_enabled:
            cfg.logs_dir.mkdir(parents=True, exist_ok=True)
            lock_file = (cfg.logs_dir / "capture.lock").open("a")
        if lock_file:
            try:
                fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                lock_file.close()
                raise RuntimeError("A NetAegis capture worker already owns this project lock") from error
        try:
            runtime._shutdown.clear()
            await asyncio.to_thread(runtime.sniffer.start, enable_live=cfg.packet_capture_enabled)
            await runtime.run_serialized(runtime._sample_idle)
            runtime._running_loop_task = asyncio.create_task(_background_monitor())
            logger.info(
                "NetAegis started (host=%s port=%s firewall_mode=%s simulation=%s)",
                cfg.app_host, cfg.app_port, cfg.firewall_mode, cfg.simulation_enabled,
            )
            yield
        finally:
            runtime._shutdown.set()
            runtime._simulation_status.update(active=False, paused=False)
            tasks = [task for task in (runtime._simulation_task, runtime._running_loop_task) if task]
            try:
                await asyncio.gather(*tasks, return_exceptions=True)
                await asyncio.to_thread(runtime.sniffer.stop)
                await asyncio.to_thread(runtime.pcap_manager.shutdown)
                if runtime.mitigation.firewall.mode == "live":
                    await asyncio.to_thread(runtime.shutdown_firewall)
            finally:
                if lock_file:
                    lock_file.close()
            logger.info("NetAegis stopped")

    application = FastAPI(
        title="NetAegis — Adaptive DDoS Intrusion Prevention System",
        version="2.0.0",
        lifespan=lifespan,
    )
    application.state.runtime = runtime

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-NetAegis-Signature", "X-NetAegis-Timestamp"],
    )

    application.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

    @application.middleware("http")
    async def browser_policy(request: Request, call_next):
        origin = request.headers.get("origin")
        if request.method == "POST" and (
            (origin and origin not in cfg.cors_origins)
            or request.headers.get("sec-fetch-site") == "cross-site"
        ):
            return JSONResponse({"detail": "Untrusted browser origin"}, status_code=403)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path == "/":
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
            )
        return response

    if STATIC_DIR.exists():
        application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @application.get("/", include_in_schema=False)
    async def dashboard_home():
        index_file = STATIC_DIR / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file))
        return JSONResponse({
            "project": "NetAegis",
            "module": "Adaptive DDoS Intrusion Prevention System",
            "status": "RUNNING",
        })

    application.include_router(build_api_router(runtime))
    return application


app = create_app()


def _run_monitor_cli(duration: int = 10) -> None:
    rt = NetAegisRuntime()
    rt.sniffer.start(enable_live=rt.settings.packet_capture_enabled)
    print(f"NetAegis monitor started (mode={rt.sniffer.mode}, interface={rt.settings.network_interface})")
    end = time.time() + duration
    try:
        while time.time() < end:
            pkts = rt.sniffer.drain_packets(max_items=500)
            snap = rt.process_packets(pkts)
            print(
                f"pps={snap['traffic']['pps']} threat={snap['threat']['attack_type']} "
                f"risk={snap['threat']['risk_score']} guardian={snap['guardian']['guardian_state']} "
                f"dai={snap['guardian']['dai_score']}"
            )
            time.sleep(1.0)
    finally:
        rt.sniffer.stop()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="NetAegis Adaptive DDoS IPS CLI")
    parser.add_argument(
        "--mode",
        choices=["dashboard", "monitor", "simulation", "demo", "test"],
        default="dashboard",
        help="Execution mode",
    )
    parser.add_argument(
        "--scenario",
        default="syn_flood",
        help="Scenario for --mode simulation",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=5,
        help="Duration in seconds for monitor/simulation",
    )
    return parser.parse_args(argv)


def main_cli(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    settings = get_settings()

    if args.mode == "dashboard":
        import uvicorn

        uvicorn.run(
            app,
            host=settings.app_host,
            port=settings.app_port,
            reload=False,
            proxy_headers=False,
        )
        return 0

    if args.mode == "monitor":
        _run_monitor_cli(duration=args.duration)
        return 0

    if args.mode == "simulation":
        rt = NetAegisRuntime(settings=settings)
        sim = TrafficSimulator(rt)
        snap = sim.run_step(args.scenario, intensity=1, persist=True)
        print(json.dumps({
            "scenario": args.scenario,
            "simulation_mode": snap["simulation_mode"],
            "traffic_pps": snap["traffic"]["pps"],
            "threat": snap["threat"],
            "guardian_state": snap["guardian"]["guardian_state"],
            "dai_score": snap["guardian"]["dai_score"],
            "mitigation": snap["mitigation"],
        }, indent=2))
        return 0

    if args.mode == "demo":
        print(json.dumps(run_demo(NetAegisRuntime(settings=settings)), indent=2))
        return 0

    if args.mode == "test":
        proc = subprocess.run([sys.executable, "-m", "pytest", "-v"], check=False)
        return int(proc.returncode)

    return 1


if __name__ == "__main__":
    raise SystemExit(main_cli())
