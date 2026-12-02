#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
[[ -d logs ]] || exit 0
exec 9>logs/netaegis-control.lock
flock 9
if [[ ! -s logs/netaegis.pid ]]; then
  echo "NetAegis is stopped."
  exit 0
fi
read -r pid < logs/netaegis.pid
if [[ ! "$pid" =~ ^[0-9]+$ ]]; then
  echo "Invalid NetAegis PID file." >&2
  exit 1
fi
is_running() {
  [[ -r "/proc/$pid/status" ]] && ! grep -q '^State:.*Z' "/proc/$pid/status"
}
if is_running; then
  if [[ "$(readlink "/proc/$pid/cwd")" != "$PWD" ]] ||
     ! tr '\0' '\n' < "/proc/$pid/cmdline" | grep -Fxq 'dashboard'; then
    echo "PID $pid does not belong to this NetAegis dashboard." >&2
    exit 1
  fi
  kill -TERM "$pid"
  for ((attempt=0; attempt<100; attempt++)); do
    if ! is_running; then
      break
    fi
    sleep 0.2
  done
  if is_running; then
    echo "NetAegis is still shutting down. See logs/server.log." >&2
    exit 1
  fi
fi
: > logs/netaegis.pid
echo "NetAegis stopped."
