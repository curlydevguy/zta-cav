#!/usr/bin/env bash
# ==============================================================================
#  IIT Roorkee ZTA-CAV — Unified Mission Control Launcher
#  Launches Live Terminal Packet Inspector + 3D Digital Twin Visualizer
# ==============================================================================
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR" || exit 1

exec python3 "$DIR/run_cav_digital_twin.py" "$@"
