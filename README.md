# Zero Trust Architecture for Intra-Vehicle Networks (ZTA-CAV)
### *Closed-Loop Cyber-Physical Co-Simulation & 3D Digital Twin Platform*
**Indian Institute of Technology Roorkee (IIT Roorkee)**

---

## 📌 Executive Summary

Modern Connected and Autonomous Vehicles (CAVs) rely heavily on Controller Area Network (CAN 2.0B / CAN-FD) architectures for in-vehicle communication. However, legacy CAN protocol implicitly trusts every frame on the bus, leaving safety-critical actuators (Electronic Power Steering, Electronic Stability Control, Adaptive Cruise Control) vulnerable to spoofing, runaway throttle, and stealthy overtime drift attacks.

This project implements a **NIST SP 800-207 compliant Zero Trust Architecture (ZTA)** specifically tailored for in-vehicle microcontroller constraints:
1. **Continuous Monitoring (CM)**: 100Hz physical invariant checking across 24 sensor nodes.
2. **Policy Decision Point (PDP)**: Cross-sensor kinematic consensus scoring (\(< 0.2\,\text{ms}\) policy evaluation latency).
3. **Policy Enforcement Point (PEP)**: Fail-operational isolation that revokes malicious frames at the bus interface.
4. **Virtual Sensor Synthesis**: Kinematic observers that reconstruct true ground states to ensure uninterrupted vehicle stability under active attack.

---

## 🏛️ Experimental Methodology: 3-Phase Multi-Stage Benchmark

The pipeline runs on a realistic physical digital twin of the **IIT Roorkee Campus Road Network** around the Thomason Building Roundabout, partitioned into three continuous 500-second operational sections (Total: **25 Minutes / 1,500s**):

| Phase | Time Window | System Configuration | Behavioral Dynamics |
| :--- | :--- | :--- | :--- |
| **Part 1: Normal Baseline** | `00:00 – 08:20`<br>*(0 – 500s)* | Nominal Cruise<br>No Attacks / No ZTA | Clean CAN bus traffic, nominal speed (\(50\,\text{km/h}\)), trust score \(1.00\). |
| **Part 2: Legacy System** | `08:20 – 16:40`<br>*(500 – 1000s)* | Unprotected Vehicle<br>(Implicit Trust) | Naive ECUs accept corrupted frames.<br>• **Progressive Steering Drift**: Vehicle slowly pulls off-lane onto the road shoulder.<br>• **Progressive Radar Drift**: Creeping distance shrinkage induces creeping deceleration.<br>• **Runaway Throttle & Phantom Braking**: Abrupt emergency stops and throttle surges. |
| **Part 3: Fail-Operational ZTA** | `16:40 – 25:00`<br>*(1000 – 1500s)* | Active ZTA Controller<br>(PDP + PEP + Synthesizer) | Real-time policy evaluation drops malicious frames, marks faulty sensors as `REVOKED`, and engages `RESILIENT_SHIELD` maintaining rock-solid trajectory and speed. |

---

## 🚀 Quick Start Guide

### Installation
```bash
git clone https://github.com/curlydevguy/zta-cav.git
cd zta-cav

# (Optional) Install TraCI for full SUMO co-simulation:
pip install -r requirements.txt
```

### Option 1: Instant 3D Digital Twin (Zero Dependencies)
You can explore the pre-baked 25-minute benchmark immediately without running any simulation:
- Simply open `3d_visualizer.html` in any modern web browser (Brave, Chrome, Firefox, Edge).
- Or run via terminal:
  ```bash
  ./open.sh
  # or
  ./run_pipeline.sh --open-only
  ```

### Option 2: One-Click Execution in VS Code
1. Open this repository in VS Code:
   ```bash
   code .
   ```
2. Press **`Ctrl` + `Shift` + `B`** (Default Build Task).
   - This automatically runs the 25-minute co-simulation, exports 15,001 frames of 10Hz telemetry, and opens the 3D Digital Twin in your browser.

### Option 3: Terminal Co-Simulation
```bash
# Run the complete 25-minute research pipeline
./run_pipeline.sh

# Fast 5-minute presentation demo
./run_pipeline.sh 300.0
```

### Option 4: Real-Time SUMO-GUI Window
To watch the physical vehicle navigation in the SUMO micro-simulation GUI:
```bash
python3 run_iitr_experiment.py --gui --duration 1500.0 --delay 0.05
```

---

## 📂 Project Directory Structure

```
zta-cav/
├── run_pipeline.sh              # Master automated pipeline execution script
├── open.sh                      # Quick launcher for 3D visualizer
├── requirements.txt             # Python dependencies (TraCI)
├── run_iitr_experiment.py       # Closed-loop SUMO + CAN + ZTA co-simulation runner
├── 3d_visualizer.html           # Hardware-accelerated Three.js WebGL Digital Twin
├── telemetry_data.js            # Synchronized 10Hz 3D telemetry dataset (15,001 frames)
├── three.min.js                 # Bundled Three.js engine (offline reliability)
├── OrbitControls.js             # Three.js 360-degree camera controller
├── PIPELINE_ARCHITECTURE.md     # Detailed block diagrams & architectural specs
├── README.md                    # Project documentation (this file)
│
├── controller/                  # Zero Trust Controller Subsystem
│   ├── policy.py                # Manufacturer physical invariant specs & consensus groups
│   ├── zta_controller.py        # PDP & PEP evaluation engine (CM -> PE -> PA -> PEP)
│   ├── traci_actuator.py        # TraCI physical actuator bridge for SUMO vehicle control
│   └── virtual_sensors.py       # Analytical kinematic observer & state synthesizer
│
├── sim/                         # Vehicle & CAN Bus Simulation
│   ├── bus_sim.py               # 24-node CAN 2.0B bus model & progressive drift injectors
│   └── co_sim.py                # TraCI bridge coupling SUMO vehicle physics to CAN nodes
│
├── tools/                       # Utilities & Export Pipelines
│   └── export_3d_telemetry.py   # 10Hz resampler with Indian left-hand driving layout
│
├── docs/                        # Research Documentation & Visual Assets
│   ├── Intra_Vehicle_ZTA_Research_Report.pdf  # Comprehensive academic research report
│   ├── generate_report.py       # Report generation script
│   └── figures/                 # Publication-quality benchmark render diagrams
│
├── logs/                        # Simulation Data Traces (gitignored .jsonl outputs)
└── .vscode/                     # VS Code tasks & launch configurations (Ctrl+Shift+B)
```

---

## 🔬 Mathematical Formulation of Progressive Drift

Standard threshold detectors fail against progressive drift because early perturbation is within natural sensor noise floor (\(\Delta x < 2\sigma\)). This pipeline implements the quadratic progressive drift model:

$$\delta(t) = \alpha \cdot \Delta t \cdot \left[1 + \beta \cdot \Delta t\right]$$

- **Steering Drift**: \(\delta_{\theta}(t) = 1.1 \cdot \Delta t \cdot (1 + 0.025 \Delta t)^\circ\)
- **Velocity Drift**: \(\delta_{v}(t) = 0.12 \cdot \Delta t \cdot (1 + 0.030 \Delta t)\,\text{m/s}\)
- **Detection via Cross-Sensor Consensus**:
  $$\text{Residual} = \left| v_{\text{VEH}} - \text{median}(v_{\text{FL}}, v_{\text{FR}}, v_{\text{RL}}, v_{\text{RR}}) \right|$$
  When \(\text{Residual} > 3.0\,\text{m/s}\), the PDP transitions from `ALLOW` \(\to\) `FLAG` \(\to\) `REVOKE`, enforcing virtual kinematic synthesis without triggering false positives during baseline cruising.
