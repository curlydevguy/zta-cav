#!/usr/bin/env bash
set -e

# ==============================================================================
#  IIT ROORKEE — ZERO TRUST ARCHITECTURE FOR CAVs (ZTA-CAV)
#  Automated End-to-End Co-Simulation & 3D Digital Twin Pipeline
#  Supports: Intra-Vehicle CAN ZTA & Multi-Vehicle V2X Zero Trust Network
# ==============================================================================

PROJ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJ_DIR"

DURATION="120.0"
USE_GUI=""
OPEN_ONLY=false
RUN_V2X=false

# Function to reliably launch web simulator in browser
open_browser() {
  local page="${1:-3d_visualizer.html}"
  local ts=$(date +%s)
  local target_url="file://${PROJ_DIR}/${page}?_t=${ts}"
  echo "🌐 Spawning Visualizer in browser ($target_url)..."
  if command -v brave-browser >/dev/null 2>&1; then
    brave-browser --no-sandbox "$target_url" >/dev/null 2>&1 &
  elif command -v brave >/dev/null 2>&1; then
    brave --no-sandbox "$target_url" >/dev/null 2>&1 &
  elif command -v google-chrome >/dev/null 2>&1; then
    google-chrome --no-sandbox "$target_url" >/dev/null 2>&1 &
  elif command -v chromium >/dev/null 2>&1; then
    chromium --no-sandbox "$target_url" >/dev/null 2>&1 &
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$target_url" >/dev/null 2>&1 &
  elif command -v firefox >/dev/null 2>&1; then
    firefox "$target_url" >/dev/null 2>&1 &
  else
    echo "Please open in browser: $target_url"
  fi

  # In KDE Plasma on Wayland: Explicitly activate browser window
  if command -v qdbus-qt6 >/dev/null 2>&1; then
    (
      sleep 0.3
      local kscript=$(mktemp /tmp/kwin_raise_XXXXXX.js)
      cat << 'KWIN_EOF' > "$kscript"
      var wins = workspace.windowList();
      for (var i = 0; i < wins.length; i++) {
        var w = wins[i];
        if (w.resourceClass.indexOf("brave") !== -1 || w.caption.indexOf("Digital Twin") !== -1 || w.caption.indexOf("V2X") !== -1) {
          workspace.activeWindow = w;
          break;
        }
      }
KWIN_EOF
      qdbus-qt6 org.kde.KWin /Scripting org.kde.kwin.Scripting.loadScript "$kscript" "raise_sim" >/dev/null 2>&1
      qdbus-qt6 org.kde.KWin /Scripting org.kde.kwin.Scripting.start >/dev/null 2>&1
      sleep 0.2
      qdbus-qt6 org.kde.KWin /Scripting org.kde.kwin.Scripting.unloadScript "raise_sim" >/dev/null 2>&1
      rm -f "$kscript"
    ) >/dev/null 2>&1 &
  fi
}

# Parse arguments
while [[ $# -gt 0 ]]; do
  case "$1" in
    --v2x)
      RUN_V2X=true
      shift
      ;;
    --gui)
      USE_GUI="--gui"
      shift
      ;;
    --view|--open|--open-only)
      OPEN_ONLY=true
      shift
      ;;
    --duration)
      DURATION="$2"
      shift 2
      ;;
    --help|-h)
      echo "Usage: ./run_pipeline.sh [OPTIONS]"
      echo ""
      echo "Options:"
      echo "  --v2x          Run Multi-Vehicle V2X Zero Trust Network Pipeline & Visualizer"
      echo "  --open-only    Open visualizer without re-running simulation"
      echo "  --duration [s] Simulation duration in seconds (default: 120s for V2X, 1500s for CAN)"
      echo "  --gui          Launch with real-time SUMO-GUI visual window (for CAN)"
      echo "  --help, -h     Show this help message"
      echo ""
      echo "Examples:"
      echo "  ./run_pipeline.sh --v2x               # Run V2X Network simulation + visualizer"
      echo "  ./run_pipeline.sh --v2x --open-only   # Instantly open V2X visualizer"
      echo "  ./run_pipeline.sh                     # Full Intra-Vehicle CAN experiment"
      exit 0
      ;;
    *)
      if [[ "$1" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
        DURATION="$1"
      fi
      shift
      ;;
  esac
done

if [ "$RUN_V2X" = true ]; then
  echo "================================================================================"
  echo "  📡  IIT ROORKEE — MULTI-VEHICLE V2X ZERO TRUST NETWORK PIPELINE"
  echo "  18 Vehicles • 3 Fixed RSUs • Sybil, Replay & Position Spoofing Defense"
  echo "================================================================================"

  if [ "$OPEN_ONLY" = true ]; then
    open_browser "v2x_visualizer.html"
    echo "✅ V2X Visualizer launched successfully!"
    exit 0
  fi

  echo ""
  echo "[Step 1/2] Simulating V2X Network Broadcasts & Evaluating PDP Trust..."
  python3 tools/export_v2x_telemetry.py

  echo ""
  echo "[Step 2/2] Spawning V2X 3D Network Visualizer..."
  open_browser "v2x_visualizer.html"

  echo ""
  echo "================================================================================"
  echo "  ✅ V2X Zero Trust Network Pipeline completed successfully!"
  echo "  🌐 Visualizer URL: file://${PROJ_DIR}/v2x_visualizer.html"
  echo "================================================================================"
  exit 0
fi

# Default Intra-Vehicle CAN Pipeline
MINS=$(python3 -c "print(f'{float($DURATION)/60.0:.1f}')")
echo "================================================================================"
echo "  🏛️  IIT ROORKEE — INTRA-VEHICLE ZERO TRUST ARCHITECTURE (ZTA-CAV)"
echo "  Co-Simulation Pipeline: SUMO Physics + CAN Bus + ZTA PDP/PEP Controller"
echo "================================================================================"
echo "  • Duration:      ${DURATION}s (${MINS} minutes)"
echo "  • Architecture:  Part 1 (Baseline) | Part 2 (Unprotected + Drift) | Part 3 (ZTA Defense)"
echo "  • Target:        IIT Roorkee Campus (Thomason Roundabout)"
echo "================================================================================"

if [ "$OPEN_ONLY" = true ]; then
  open_browser "3d_visualizer.html"
  echo "✅ Web Simulator launched successfully!"
  exit 0
fi

echo ""
echo "[Step 1/2] Executing SUMO + CAN + Zero Trust Co-Simulation..."
python3 run_iitr_experiment.py --duration "$DURATION" $USE_GUI

echo ""
echo "[Step 2/2] Exporting Synchronized 10Hz 3D Telemetry (telemetry_data.js)..."
python3 tools/export_3d_telemetry.py

open_browser "3d_visualizer.html"

echo ""
echo "================================================================================"
echo "  ✅ Pipeline execution completed successfully!"
echo "  🌐 Web Simulator: file://${PROJ_DIR}/3d_visualizer.html"
echo "================================================================================"
