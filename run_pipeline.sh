#!/usr/bin/env bash
set -e

# ==============================================================================
#  IIT ROORKEE — ZERO TRUST ARCHITECTURE FOR CAVs (ZTA-CAV)
#  Automated End-to-End Co-Simulation & 3D Digital Twin Pipeline
# ==============================================================================

PROJ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJ_DIR"

DURATION="1500.0"
USE_GUI=""
OPEN_ONLY=false

# Function to reliably launch web simulator in browser
open_browser() {
  local ts=$(date +%s)
  local target_url="file://${PROJ_DIR}/3d_visualizer.html?_t=${ts}"
  echo "🌐 Spawning 3D Web Simulator in browser ($target_url)..."
  if command -v brave-browser >/dev/null 2>&1; then
    brave-browser --no-sandbox "$target_url" >/dev/null 2>&1 &
  elif command -v brave >/dev/null 2>&1; then
    brave --no-sandbox "$target_url" >/dev/null 2>&1 &
  elif command -v google-chrome >/dev/null 2>&1; then
    google-chrome --no-sandbox "$target_url" >/dev/null 2>&1 &
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$target_url" >/dev/null 2>&1 &
  elif command -v firefox >/dev/null 2>&1; then
    firefox "$target_url" >/dev/null 2>&1 &
  else
    echo "Please open in browser: $target_url"
  fi

  # In KDE Plasma on Wayland: Focus-stealing prevention blocks background commands from raising windows.
  # Explicitly activate and raise the Brave / browser window to foreground:
  if command -v qdbus-qt6 >/dev/null 2>&1; then
    (
      sleep 0.3
      local kscript=$(mktemp /tmp/kwin_raise_XXXXXX.js)
      cat << 'EOF' > "$kscript"
      var wins = workspace.windowList();
      for (var i = 0; i < wins.length; i++) {
        var w = wins[i];
        if (w.resourceClass.indexOf("brave") !== -1 || w.caption.indexOf("Digital Twin") !== -1 || w.caption.indexOf("Brave") !== -1) {
          workspace.activeWindow = w;
          break;
        }
      }
EOF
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
      echo "Usage: ./run_pipeline.sh [DURATION_SECONDS] [OPTIONS]"
      echo ""
      echo "Options:"
      echo "  [number]       Simulation duration in seconds (default: 1500.0 = 25 min)"
      echo "  --gui          Launch with real-time SUMO-GUI visual window"
      echo "  --open-only    Open existing 3D visualizer without re-running simulation"
      echo "  --help, -h     Show this help message"
      echo ""
      echo "Examples:"
      echo "  ./run_pipeline.sh             # Full 25-minute headless experiment"
      echo "  ./run_pipeline.sh 300.0       # Quick 5-minute presentation demo"
      echo "  ./run_pipeline.sh --open-only # Instantly view existing results"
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
  open_browser
  echo "✅ Web Simulator launched successfully!"
  exit 0
fi

# 1. Immediately launch browser so user sees the 3D Web Simulator right away!
echo ""
echo "[WebSim] Launching 3D Digital Twin Visualizer..."
open_browser

echo ""
echo "[Step 1/2] Executing SUMO + CAN + Zero Trust Co-Simulation..."
python3 run_iitr_experiment.py --duration "$DURATION" $USE_GUI

echo ""
echo "[Step 2/2] Exporting Synchronized 10Hz 3D Telemetry (telemetry_data.js)..."
python3 tools/export_3d_telemetry.py

# Bring browser to focus once new telemetry is compiled
open_browser

echo ""
echo "================================================================================"
echo "  ✅ Pipeline execution completed successfully!"
echo "  🌐 Web Simulator: file://${PROJ_DIR}/3d_visualizer.html"
echo "================================================================================"
