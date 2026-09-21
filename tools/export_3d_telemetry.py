#!/usr/bin/env python3
"""
Export 10Hz synchronized 3D telemetry frames from IITR CAN trace & decisions log.
Outputs both a JSON and a JS file (for zero-CORS direct local browser viewing).
"""

import json
import os
import sys
import math
from pathlib import Path
from collections import defaultdict

PROJ_ROOT = Path(__file__).resolve().parent.parent
TRACE_FILE = PROJ_ROOT / "logs" / "iitr_can_trace.jsonl"
DECISIONS_FILE = PROJ_ROOT / "logs" / "iitr_decisions.jsonl"
OUT_JS = PROJ_ROOT / "telemetry_data.js"
OUT_JSON = PROJ_ROOT / "telemetry_data.json"


def generate_highway_traffic(t: float, sec: int, actuator: str, ego_speed: float) -> list:
    """
    Generates realistic, physically separated traffic on the 2-Lane IIT Roorkee Campus Road:
    - Ego Travel Lane (Northbound): Centerline at x = +2.1m (Left lane from driver POV)
    - Oncoming Traffic Lane (Southbound): Centerline at x = -2.1m (Right lane from driver POV)
    - Yellow Centerline Divider: at x = 0.0m
    - Branching East-West Cross-Boulevard: at Thomason Roundabout
    """
    vehs = []

    # 1. V1_ONCOMING_FAST: Fast Cruiser in Legal Oncoming Lane (x = -2.1m, heading toward ego)
    # Relative closing speed: ~32 m/s. Cycles smoothly between z = +160m and -60m
    v1_rel_z = 160.0 - ((t * 32.0) % 220.0)
    vehs.append({
        "id": "V1_ONCOMING_FAST",
        "name": "Silver Oncoming Cruiser",
        "type": "sedan_silver",
        "rel_x": -2.1,
        "rel_z": round(v1_rel_z, 2),
        "speed": 16.5,
        "braking": False,
        "lane": "ONCOMING",
        "status": "Incoming (60 km/h)"
    })

    # 2. V2_ONCOMING_BUS: Electric Campus Transit in Legal Oncoming Lane (x = -2.1m)
    # Staggered behind V1, cruising steadily at 45 km/h in oncoming lane
    v2_rel_z = 160.0 - (((t + 8.5) * 26.0) % 220.0)
    vehs.append({
        "id": "V2_ONCOMING_BUS",
        "name": "Red Campus Transit",
        "type": "suv_red",
        "rel_x": -2.1,
        "rel_z": round(v2_rel_z, 2),
        "speed": 12.5,
        "braking": False,
        "lane": "ONCOMING",
        "status": "Incoming Transit (45 km/h)"
    })

    # 3. V3_LEADER: Lead Vehicle Traveling in Our Lane (x = +2.1m, ahead of ego)
    # Maintains safe following distance (28m - 36m) ahead in our lane
    v3_base_z = 32.0 + 3.0 * math.sin(t / 7.0)
    v3_status = "Lead Vehicle (In Lane)"
    v3_braking = False
    if sec == 2 and actuator == "PHANTOM_BRAKING":
        v3_base_z = min(85.0, v3_base_z + 30.0)
        v3_status = "Pulling Away (Ego False Braking)"
    elif sec == 2 and actuator == "RUNAWAY_ACCEL":
        v3_status = "⚠️ EGO SURGING RAPIDLY TOWARD LEAD REAR!"
        v3_braking = True
    vehs.append({
        "id": "V3_LEADER",
        "name": "Pearl Lead Car",
        "type": "pearl_lead",
        "rel_x": 2.1,
        "rel_z": round(v3_base_z, 2),
        "speed": 13.8,
        "braking": v3_braking,
        "lane": "CENTER",
        "status": v3_status
    })

    # 4. V4_FOLLOWER: Trailing Vehicle in Our Lane Behind Us (x = +2.1m, z < 0)
    v4_rel_z = -22.0 + 2.0 * math.cos(t / 9.0)
    v4_x = 2.1
    v4_braking = False
    v4_status = "Following Safely (-22m)"
    if sec == 2 and actuator == "PHANTOM_BRAKING":
        v4_rel_z = -9.0  # Safely decelerates behind ego during phantom braking
        v4_braking = True
        v4_status = "⚠️ DECELERATING (Ego Braking Ahead)"
    vehs.append({
        "id": "V4_FOLLOWER",
        "name": "Black Coupe",
        "type": "black_coupe",
        "rel_x": round(v4_x, 2),
        "rel_z": round(v4_rel_z, 2),
        "speed": 13.8,
        "braking": v4_braking,
        "lane": "CENTER",
        "status": v4_status
    })

    # 5. V5_ONCOMING: Cyan Hatchback in Legal Oncoming Lane (x = -2.1m)
    # Staggered smoothly in Southbound oncoming flow, strictly adhering to legal lane
    v5_rel_z = 160.0 - (((t + 16.0) * 28.0) % 220.0)
    vehs.append({
        "id": "V5_ONCOMING",
        "name": "Cyan Hatchback",
        "type": "cyan_hatchback",
        "rel_x": -2.1,
        "rel_z": round(v5_rel_z, 2),
        "speed": 14.2,
        "braking": False,
        "lane": "ONCOMING",
        "status": "Incoming (51 km/h)"
    })

    # 6. V6_ONCOMING: Amber SUV in Legal Oncoming Lane (x = -2.1m)
    # Stays strictly and safely in the legal oncoming lane
    v6_rel_z = 150.0 - ((t * 36.0) % 210.0)
    vehs.append({
        "id": "V6_ONCOMING",
        "name": "Amber SUV",
        "type": "suv_amber",
        "rel_x": -2.1,
        "rel_z": round(v6_rel_z, 2),
        "speed": 15.5,
        "braking": False,
        "lane": "ONCOMING",
        "status": "Incoming (56 km/h)"
    })

    return vehs

def main():
    print(f"Loading decisions from {DECISIONS_FILE}...")
    if not DECISIONS_FILE.exists():
        print(f"Error: {DECISIONS_FILE} not found. Run simulation first.")
        sys.exit(1)

    # 1. Group decisions by rounded timestamp at 0.1s resolution (10 Hz)
    time_buckets = defaultdict(lambda: {
        "ts": 0.0,
        "nodes": {},
        "attacks": [],
        "revoked": set(),
        "pep_state": "ACTIVE",
        "actuator_state": "NORMAL",
        "speed": 0.0,
        "accel_x": 0.0,
        "yaw_rate": 0.0,
        "steer_angle": 0.0,
        "brake_press": 0.0,
        "throttle_pos": 0.0,
        "wheel_speed": 0.0,
    })

    with open(DECISIONS_FILE, "r") as f:
        for line in f:
            if not line.strip():
                continue
            d = json.loads(line)
            ts = round(d["ts"], 1)  # 0.1s step
            bucket = time_buckets[ts]
            bucket["ts"] = ts
            
            node_id = d["node_id"]
            val = d["value"]
            gt = d.get("gt_value", val)
            trust = d.get("trust_score", 1.0)
            verdict = d.get("verdict", "ALLOW")
            pep = d.get("pep_state", "ACTIVE")
            
            bucket["nodes"][node_id] = {
                "val": round(val, 3),
                "gt": round(gt, 3),
                "trust": round(trust, 2),
                "verdict": verdict,
                "pep": pep
            }

            if verdict == "REVOKE":
                bucket["revoked"].add(node_id)

            gt_atk = d.get("ground_truth_attack", "none")
            if gt_atk != "none" and gt_atk != "":
                bucket["attacks"].append({
                    "node_id": node_id,
                    "attack": gt_atk,
                    "wire": round(val, 3),
                    "gt": round(gt, 3),
                    "diff": round(abs(val - gt), 3),
                    "trust": round(trust, 2)
                })

            # Actuator action and section
            if "section" in d:
                bucket["section"] = d["section"]
            if "actuator_action" in d:
                bucket["actuator_state"] = d["actuator_action"]
            if "lat_offset" in d:
                bucket["lat_offset"] = d["lat_offset"]
            if "nearby_vehicles" in d and d["nearby_vehicles"]:
                bucket["nearby_vehicles"] = d["nearby_vehicles"]

            # Key kinematic values
            if node_id == "SPEED_VEH":
                bucket["speed"] = max(0.0, round(gt, 3))
            elif node_id == "IMU_ACCEL_X":
                bucket["accel_x"] = round(gt, 3)
            elif node_id == "IMU_YAW_RATE":
                bucket["yaw_rate"] = round(gt, 3)
            elif node_id == "STEER_ANGLE":
                bucket["steer_angle"] = round(gt, 3)
            elif node_id == "BRAKE_PRESS":
                bucket["brake_press"] = round(val, 3)
            elif node_id == "THROTTLE_POS":
                bucket["throttle_pos"] = round(val, 3)
            elif node_id == "WHEEL_SPD_FL":
                bucket["wheel_speed"] = max(0.0, round(gt, 3))

    # Determine actuator state from revoked set
    frames = []
    sorted_times = sorted(time_buckets.keys())
    
    for ts in sorted_times:
        b = time_buckets[ts]
        revoked_list = sorted(list(b["revoked"]))
        
        # Section identification
        sec = b.get("section", 1)
        if sec == 1 and ts >= 300.0 and ts < 600.0:
            sec = 2
        elif sec == 1 and ts >= 600.0:
            sec = 3

        sec_names = {
            1: "Part 1: Normal Baseline (No Attack, Standard Cruise)",
            2: "Part 2: Today's Legacy Automotive System (CAN 2.0B / No ZTA — Implicit Trust)",
            3: "Part 3: ZTA Resilient Shield (Randomized Attacks, ZTA Active)"
        }

        # Actuator mode
        actuator_mode = b.get("actuator_state", "NORMAL")
        if sec == 1:
            actuator_mode = "NORMAL"
        elif sec == 2:
            if len(b["attacks"]) > 0:
                has_runaway = any(a.get("attack") == "runaway_throttle" or a["node_id"] == "THROTTLE_POS" for a in b["attacks"])
                has_steer = any(a["node_id"] in ("STEER_ANGLE", "IMU_YAW_RATE") for a in b["attacks"])
                if has_runaway:
                    actuator_mode = "RUNAWAY_ACCEL"
                elif has_steer:
                    actuator_mode = "LATERAL_SWERVE"
                else:
                    actuator_mode = "PHANTOM_BRAKING"
            elif actuator_mode in ("PHANTOM_BRAKING", "LATERAL_SWERVE", "RUNAWAY_ACCEL"):
                actuator_mode = actuator_mode
            else:
                actuator_mode = "NORMAL"
        elif sec == 3:
            if len(revoked_list) > 0 or len(b["attacks"]) > 0:
                actuator_mode = "RESILIENT_SHIELD"
            else:
                actuator_mode = "NORMAL"

        # Attacked sensor details
        atk_sensor = ""
        atk_type = ""
        if b["attacks"]:
            atk_sensor = b["attacks"][0]["node_id"]
            atk_type = b["attacks"][0]["attack"]

        frame = {
            "t": ts,
            "section": sec,
            "section_name": sec_names.get(sec, "Normal"),
            "attacked_sensor": atk_sensor,
            "attack_type": atk_type,
            "speed": b["speed"],
            "speed_kmh": round(b["speed"] * 3.6, 1),
            "accel_x": b["accel_x"],
            "yaw_rate": b["yaw_rate"],
            "steer_angle": b["steer_angle"],
            "lat_offset": b.get("lat_offset", 0.0),
            "nearby_vehicles": generate_highway_traffic(ts, sec, actuator_mode, b["speed"]),
            "brake_press": b["brake_press"],
            "throttle_pos": b["throttle_pos"],
            "actuator": actuator_mode,
            "revoked": revoked_list,
            "attacks": b["attacks"],
            "nodes": b["nodes"]
        }
        frames.append(frame)

    print(f"Exported {len(frames)} synchronized 10Hz frames (total duration: {frames[-1]['t'] if frames else 0}s).")

    # Write JS file (window.TELEMETRY_DATA = [...])
    with open(OUT_JS, "w") as f:
        f.write("// Auto-generated synchronized 10Hz 3D Telemetry trace\n")
        f.write("window.TELEMETRY_DATA = ")
        json.dump(frames, f)
        f.write(";\n")
    print(f"Saved JS:   {OUT_JS} ({os.path.getsize(OUT_JS) // 1024} KB)")

    # Write JSON file as well
    with open(OUT_JSON, "w") as f:
        json.dump(frames, f)
    print(f"Saved JSON: {OUT_JSON} ({os.path.getsize(OUT_JSON) // 1024} KB)")

if __name__ == "__main__":
    main()
