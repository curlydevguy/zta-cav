#!/usr/bin/env bash
# Quick launcher for Live ZTA-CAV Mission Control (App Mode + Live Terminal)
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"
exec python3 run_cav_digital_twin.py "$@"
