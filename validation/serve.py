"""Launch the real FastAPI app with process-owned disposable test paths."""
from __future__ import annotations

import argparse
from pathlib import Path
import os

import uvicorn

from validation.common import settings_for


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    cfg = settings_for(args.directory, app_port=args.port,
                       cors_origins=[f"http://127.0.0.1:{args.port}"], api_rate_limit_per_minute=300)
    os.environ["DATABASE_PATH"] = str(cfg.database_path)
    from config.logging_config import configure_logging

    configure_logging("WARNING", cfg.logs_dir)
    from main import create_app

    uvicorn.run(create_app(cfg), host="127.0.0.1", port=args.port,
                log_level="warning", proxy_headers=False)


if __name__ == "__main__":
    main()
