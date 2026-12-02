#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077
if ! python3 -c 'import sys; assert sys.version_info >= (3, 11)' 2>/dev/null; then
  echo "NetAegis requires Python 3.11 or newer." >&2
  exit 1
fi
if [[ ! -x venv/bin/python ]]; then
  echo "Set up the virtual environment with ./scripts/setup_kali.sh." >&2
  exit 1
fi
mkdir -p logs
exec 9>logs/netaegis-control.lock
flock 9
if [[ -s logs/netaegis.pid ]]; then
  read -r pid < logs/netaegis.pid
  if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null &&
     ! grep -q '^State:.*Z' "/proc/$pid/status"; then
    echo "A process already owns the NetAegis PID file ($pid)." >&2
    exit 1
  fi
fi
url="$(venv/bin/python -c '
from config.settings import get_settings
from storage.database import DatabaseManager
from pathlib import Path
import fastapi, uvicorn, scapy, psutil, websockets
s = get_settings()
assert DatabaseManager(s.database_path).health_check(), "SQLite health check failed"
for name in ("index.html", "css/style.css", "js/api.js", "js/charts.js", "js/dashboard.js"):
    assert Path("dashboard/static", name).is_file(), f"Missing dashboard asset: {name}"
host = f"[{s.app_host}]" if ":" in s.app_host else s.app_host
print(f"http://{host}:{s.app_port}")
')"
nohup venv/bin/python -m main --mode dashboard >logs/server.log 2>&1 </dev/null 9>&- &
pid=$!
echo "$pid" > logs/netaegis.pid
for ((attempt=0; attempt<50; attempt++)); do
  if ! kill -0 "$pid" 2>/dev/null; then
    break
  fi
  if curl --noproxy '*' --silent --fail --max-time 1 "$url/api/health" | venv/bin/python -c '
import json, sys
try:
    healthy = json.load(sys.stdin)["status"] == "HEALTHY"
except (ValueError, KeyError):
    healthy = False
sys.exit(not healthy)
'; then
    sleep 0.2
    if kill -0 "$pid" 2>/dev/null; then
      printf 'Dashboard %s/\nAPI documentation %s/docs\n' "$url" "$url"
      exit 0
    fi
  fi
  sleep 0.2
done
kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
: >logs/netaegis.pid
echo "NetAegis failed its startup health check. See logs/server.log." >&2
exit 1
