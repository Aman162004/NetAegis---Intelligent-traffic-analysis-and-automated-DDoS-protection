#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077
export PACKET_CAPTURE_ENABLED=false FIREWALL_MODE=dry_run PCAP_ENABLED=false ML_ENABLED=false
export APP_HOST=127.0.0.1 GUARDIAN_ENABLED=true SIMULATION_ENABLED=true HMAC_SECRET=
export PYTHONDONTWRITEBYTECODE=1 NO_PROXY=127.0.0.1,localhost
python_bin=venv/bin/python
if [[ ! -x "$python_bin" ]]; then
  echo "NetAegis virtual environment is missing." >&2
  exit 2
fi
if [[ "${1:-}" == "--isolated-network" ]]; then
  shift
  parent_namespace=$(readlink /proc/self/ns/net)
  export XTABLES_LOCKFILE="$(mktemp /tmp/netaegis-xtables.XXXXXX)"
  trap 'unlink "$XTABLES_LOCKFILE"' EXIT
  timeout 35 unshare --user --map-root-user --net "$python_bin" -m validation.network --parent-namespace "$parent_namespace" "$@"
  exit $?
fi
exec "$python_bin" -m validation.run "$@"
