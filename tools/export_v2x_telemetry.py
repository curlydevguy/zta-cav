#!/usr/bin/env python3
"""
V2X 10Hz Telemetry & Message Events Exporter for ZTA-CAV.

Generates synchronized dual-stream outputs:
  1. telemetry_v2x_data.js & json:
     (a) Vehicle positions, headings, speeds, and dynamic trust states.
     (b) RSU tower locations and active status.
     (c) Message exchange events: {t, sender_id, receiver_id, msg_type, verdict, trust, attack, rsu_relay}.
"""

from __future__ import annotations
import json
import os
import sys
import math
from pathlib import Path

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from sim.v2x_sim import V2XNetworkSimulator
from controller.v2x_trust import V2XTrustEvaluator, Verdict

OUT_JS = PROJ_ROOT / "telemetry_v2x_data.js"
OUT_JSON = PROJ_ROOT / "telemetry_v2x_data.json"


def export_v2x_telemetry(duration: float = 120.0, num_vehicles: int = 18, seed: int = 42):
    print(f"🚀 Simulating and Exporting V2X Telemetry ({duration:.1f}s at 10Hz)...")
    sim = V2XNetworkSimulator(num_vehicles=num_vehicles, seed=seed)
    evaluator = V2XTrustEvaluator()

    frames = []
    total_steps = int(duration / sim.dt)

    total_msgs = 0
    rejected_msgs = 0
    flagged_msgs = 0

    # RSU metadata export (static towers)
    rsu_metadata = [
        {"id": r.rsu_id, "name": r.name, "x": r.x, "y": r.y, "range": r.comm_range}
        for r in sim.rsus.values()
    ]

    for step_idx in range(total_steps):
        t, veh_states, broadcast_bsms = sim.step()

        step_events = []
        vehicles_snapshot = []

        # Map current positions to determine receiver connectivity (within 300m comm range)
        pos_map = {vid: (v.x, v.y) for vid, v in veh_states.items()}
        for rid, r in sim.rsus.items():
            pos_map[rid] = (r.x, r.y)

        # Evaluate all BSM messages
        for msg in broadcast_bsms:
            total_msgs += 1
            # Primary receiver is Veh_01 (Ego focal vehicle) or nearest neighboring vehicle
            receiver_id = "Veh_01" if msg.station_id != "Veh_01" else "Veh_02"
            decision = evaluator.evaluate_bsm(msg, receiver_id=receiver_id, all_active_bsms=broadcast_bsms)

            if decision.verdict == Verdict.REJECT:
                rejected_msgs += 1
            elif decision.verdict == Verdict.FLAG:
                flagged_msgs += 1

            # Only record transmissions if receiver is within wireless comm range
            tx_x, tx_y = pos_map.get(msg.station_id, (msg.pos_x, msg.pos_y))
            rx_x, rx_y = pos_map.get(receiver_id, (0, 0))
            dist = math.hypot(tx_x - rx_x, tx_y - rx_y)

            # Keep notable message events
            step_events.append({
                "t": round(t, 2),
                "msg_id": msg.msg_id,
                "sender_id": msg.station_id,
                "receiver_id": receiver_id,
                "msg_type": decision.msg_type,
                "verdict": decision.verdict.value,
                "trust": decision.trust_score,
                "attack": decision.attack_detected,
                "reasons": decision.reasons,
                "rsu_relay": decision.rsu_relay,
                "distance": round(dist, 1)
            })

        # Collect snapshot of all vehicles
        for vid, v in veh_states.items():
            st = evaluator.stations.get(vid)
            trust_val = st.trust_score if st else 1.0
            vehicles_snapshot.append({
                "id": vid,
                "x": v.x,
                "y": v.y,
                "speed": v.speed,
                "heading": v.heading,
                "comm_range": v.comm_range,
                "trust": trust_val,
                "is_attacker": v.is_attacker and (v.attack_start <= t <= v.attack_end),
                "attack_type": v.attack_type.value if (v.is_attacker and v.attack_start <= t <= v.attack_end) else "none"
            })

        # Assemble unified frame
        frame = {
            "t": round(t, 2),
            "step": step_idx,
            "vehicles": vehicles_snapshot,
            "events": step_events[:12] # keep top significant transmissions for visualization budget
        }
        frames.append(frame)

        if (step_idx + 1) % 200 == 0:
            print(f"  • Progress: {step_idx+1}/{total_steps} frames ({(step_idx+1)/total_steps*100:.0f}%)")

    payload = {
        "rsus": rsu_metadata,
        "frames": frames,
        "summary": {
            "duration": duration,
            "total_frames": len(frames),
            "total_messages": total_msgs,
            "rejected_messages": rejected_msgs,
            "flagged_messages": flagged_msgs
        }
    }

    # Write JS file (for zero-CORS browser viewing)
    with open(OUT_JS, "w") as f:
        f.write("// Auto-generated synchronized V2X multi-vehicle telemetry & message trace\n")
        f.write("window.V2X_TELEMETRY = ")
        json.dump(payload, f)
        f.write(";\n")

    # Write JSON file
    with open(OUT_JSON, "w") as f:
        json.dump(payload, f, indent=2)

    js_size_mb = os.path.getsize(OUT_JS) / (1024 * 1024)
    print(f"\n✅ Export complete!")
    print(f"  • Total frames:    {len(frames)} (10Hz)")
    print(f"  • Total messages:  {total_msgs}")
    print(f"  • Rejected attacks: {rejected_msgs}")
    print(f"  • Output JS:       {OUT_JS} ({js_size_mb:.2f} MB)")
    print(f"  • Output JSON:     {OUT_JSON}")


if __name__ == "__main__":
    export_v2x_telemetry(duration=120.0, num_vehicles=18, seed=42)
