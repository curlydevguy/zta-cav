# IIT Roorkee CAV Zero-Trust Digital Twin Pipeline

This document explains the end-to-end architecture and how to run, inspect, and visualize the entire pipeline inside **VS Code**.

---

## 1. End-to-End Pipeline Architecture

```mermaid
flowchart TD
    subgraph SUMO ["1. Physical Road Simulation (Eclipse SUMO)"]
        A1["IIT Roorkee Campus Road Network<br/>(iitr_campus.net.xml)"] --> A2["TraCI Real-Time Socket<br/>(sim/co_sim.py)"]
        A2 --> A3["Ego Kinematics & Neighbor Traffic<br/>(Speed, Heading, Road Position)"]
    end

    subgraph CAN ["2. In-Vehicle Network & Attacks (sim/bus_sim.py)"]
        B1["24 Electronic Sensor Nodes<br/>(IMU, Radar, LiDAR, GPS, Wheels)"] --> B2["Attack Injection Engine<br/>(Spoof, Replay, Runaway, Swerve)"]
        B2 --> B3["CAN 2.0B Broadcast Trace<br/>(logs/iitr_can_trace.jsonl)"]
    end

    subgraph ZTA ["3. Zero-Trust Architecture Controller (controller/)"]
        C1["Continuous Monitoring (CM)<br/>(zta_controller.py)"] --> C2["Physical Invariants Check<br/>(policy.py)"]
        C2 --> C3["Policy Decision Point (PDP)<br/>Dynamic Trust Scoring (0.0 to 1.0)"]
        C3 --> C4{"Verdict:<br/>GRANT or REVOKE?"}
        C4 -->|REVOKE| C5["Virtual Sensor Synthesizer<br/>(virtual_sensors.py)"]
        C4 -->|GRANT| C6["Pass Raw Sensor Wire Data"]
        C5 --> C7["Policy Enforcement Point (PEP)<br/>Fail-Operational Shield (traci_actuator.py)"]
        C6 --> C7
        C7 --> C8["Decisions Log<br/>(logs/iitr_decisions.jsonl)"]
    end

    subgraph TELEM ["4. 10Hz Telemetry Synchronizer (tools/export_3d_telemetry.py)"]
        D1["Time-Bucket Resampling (10Hz)"] --> D2["Indian Left-Hand 2-Lane Coordinates"]
        D2 --> D3["Thomason Roundabout Trajectory Calculation"]
        D3 --> D4["telemetry_data.js / telemetry_data.json<br/>(15,001 Synchronized Frames / 25 Min)"]
    end

    subgraph VISUAL ["5. 3D WebGL Digital Twin (3d_visualizer.html)"]
        E1["Three.js Hardware Accelerated Rendering"]
        E2["Neoclassical Thomason Building Roundabout"]
        E3["24 Holographic ECU Status Nodes"]
        E4["Real-Time Heads-Up Display (HUD)"]
        D4 --> E1
        E1 --> E2
        E1 --> E3
        E1 --> E4
    end

    A3 --> B1
    B3 --> C1
    C8 --> D1
```

---

## 2. Ideal VS Code Multi-Panel Layout

To experience the entire pipeline simultaneously in VS Code, arrange your workspace like this:

```
+------------------------------------+------------------------------------+
|  LEFT PANEL: Controller Code       |  RIGHT PANEL: 3D Digital Twin      |
|  (controller/zta_controller.py)     |  (Built-In Simple Browser Tab)     |
|                                    |                                    |
|  - Physical Invariant Rules        |  🏎️ Live 3D Vehicle in Roorkee     |
|  - Dynamic Trust Score Equation    |  🏛️ Thomason Roundabout Junction   |
|  - Virtual Sensor Synthesizer      |  ⚡ Holographic 24 ECU Fault Nodes  |
|                                    |                                    |
+------------------------------------+------------------------------------+
|  BOTTOM PANEL: Integrated Terminal (`Ctrl + \``)                         |
|  - Step-by-step CAN broadcasts, Attack Injections, and Actuator decisions|
+-------------------------------------------------------------------------+
```

### How to set this up in 30 seconds:
1. **Open Controller code** in editor: Click `controller/zta_controller.py`.
2. **Open the 3D Visualizer tab on the right**:
   - Press **`Ctrl + Shift + P`** (Command Palette).
   - Type **`Simple Browser: Show`** and press Enter.
   - Enter: `file:///home/manpreetchaudhary/Documents/projects/zta/cav/3d_visualizer.html`
   - Drag the new tab to the right side of your screen to split the editor!
3. **Open Terminal**: Press **`Ctrl + \``**.

---

## 3. One-Click Pipeline Execution in VS Code

### Method 1: VS Code Build Shortcut (`Ctrl + Shift + B`)
Press **`Ctrl + Shift + B`** anywhere in VS Code. It automatically runs:
- `🚀 Run End-to-End Pipeline (Quick 60s)`:
  Runs SUMO + CAN ZTA co-simulation, exports telemetry, and refreshes the 3D visualizer!

### Method 2: VS Code Tasks Menu
1. Press **`Ctrl + Shift + P`** -> type **`Tasks: Run Task`**.
2. Select any stage of the pipeline:
   - **`1. Run Full Co-Simulation (15 Minutes)`**: Complete 900s 3-part experiment.
   - **`1b. Run Quick Co-Simulation (60 Seconds)`**: Rapid test run.
   - **`2. Export 3D Telemetry (10Hz)`**: Re-processes decision logs into 3D frames.
   - **`3. Open 3D Visualizer in Browser`**: Launches the web visualizer.

### Method 3: VS Code Debugger (`F5`)
1. Press **`Ctrl + Shift + D`** (Run & Debug sidebar).
2. Select **"Python: Quick Co-Simulation (60s Test)"** or **"Python: Standalone ZTA Controller"**.
3. Press **`F5`** to step through breakpoints in the Zero-Trust invariant algorithms!
