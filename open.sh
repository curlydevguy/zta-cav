#!/usr/bin/env bash
# Quick launcher for IIT Roorkee CAV 3D Digital Twin Visualizer
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$DIR/run_pipeline.sh" --open-only "$@"
