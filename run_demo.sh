#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
export PACKET_CAPTURE_ENABLED=false SIMULATION_ENABLED=true FIREWALL_MODE=dry_run PCAP_ENABLED=false
exec ./run_netaegis.sh
