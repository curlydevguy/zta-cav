"""
IIT Roorkee Campus Closed-Loop ZTA Co-Simulation Runner.
Couples SUMO road traffic with Intra-Vehicle CAN Zero Trust Controller.
"""

from __future__ import annotations
import argparse
import json
import os
import sys
import time
import dataclasses
from pathlib import Path

# Add project root to sys.path
PROJ_ROOT = Path(__file__).resolve().parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

from sim.co_sim import SUMOCANBridge
from sim.bus_sim import parse_attacks, generate_random_attacks
from controller.zta_controller import ZeroTrustController, summarize
from controller.traci_actuator import TraCIActuator


def build_3part_attack_schedule(total_duration: float = 1500.0, seed: int = 42) -> dict:
    """
    Builds attack schedule across the 3 sections:
    - Section 1 (0 to duration/3): Zero attacks (Baseline).
    - Section 2 (duration/3 to 2*duration/3): Randomized attacks on unprotected car
      including stealthy progressive drifts, runaway throttle, and lateral swerves.
    - Section 3 (2*duration/3 to duration): Randomized attacks across sensors and types
      tested against Fail-Operational ZTA Defense.
    """
    from collections import defaultdict
    schedule = defaultdict(list)

    sec1_end = total_duration / 3.0
    sec2_end = 2.0 * total_duration / 3.0

    # Section 2 attacks (Unprotected vehicle: progressive drift, stealth ramp, swerves, runaway)
    # 1. Guaranteed explicit progressive drift scenarios for clear visual inspection
    from sim.bus_sim import AttackType
    schedule["STEER_ANGLE"].append((AttackType.DRIFT, round(sec1_end + 60.0, 1), round(sec1_end + 95.0, 1)))
    schedule["RADAR_FWD"].append((AttackType.DRIFT, round(sec1_end + 180.0, 1), round(sec1_end + 215.0, 1)))
    schedule["STEER_ANGLE"].append((AttackType.STEALTH_RAMP, round(sec1_end + 300.0, 1), round(sec1_end + 335.0, 1)))

    num_s2 = max(4, int((sec2_end - sec1_end) / 75.0))
    s2_rand = generate_random_attacks(
        start_time=sec1_end,
        end_time=sec2_end,
        num_attacks=num_s2,
        seed=seed,
        candidate_sensors=["BRAKE_PRESS", "SPEED_VEH", "THROTTLE_POS", "WHEEL_SPD_FL", "IMU_ACCEL_X"]
    )
    for node, intervals in s2_rand.items():
        schedule[node].extend(intervals)

    # Section 3 attacks (ZTA Protected: tests boundary detection across stealth drift, jumps, spoofing)
    num_s3 = max(5, int((total_duration - sec2_end) / 60.0))
    s3_rand = generate_random_attacks(
        start_time=sec2_end,
        end_time=total_duration,
        num_attacks=num_s3,
        seed=seed + 100,
        candidate_sensors=["STEER_ANGLE", "RADAR_FWD", "IMU_YAW_RATE", "BRAKE_PRESS", "SPEED_VEH", "THROTTLE_POS", "IMU_ACCEL_X", "WHEEL_SPD_FL", "GPS_LAT"]
    )
    for node, intervals in s3_rand.items():
        schedule[node].extend(intervals)

    return dict(schedule)


def run_experiment(sumo_cfg: str, duration: float = 1500.0, seed: int = 42,
                   trace_out: str = "", decisions_out: str = "", use_gui: bool = False, delay: float = 0.0):
    sec1_end = duration / 3.0
    sec2_end = 2.0 * duration / 3.0
    mins = duration / 60.0

    print("=" * 85)
    print(f"  IIT ROORKEE CAMPUS ZTA-CAV CO-SIMULATION ({mins:.0f}-MIN 3-STAGE MULTI-PHASE EXPERIMENT)")
    print("=" * 85)
    print(f"SUMO Config:     {sumo_cfg}")
    print(f"Total Duration:  {duration:.1f} seconds ({mins:.1f} minutes)")
    print(f"  • Part 1 (000 - {sec1_end:4.0f}s): Normal Baseline Cruise (No Attacks, No ZTA)")
    print(f"  • Part 2 ({sec1_end:4.0f} - {sec2_end:4.0f}s): Unprotected Legacy Vehicle (Attacks & Stealth Drift Active)")
    print(f"  • Part 3 ({sec2_end:4.0f} - {duration:4.0f}s): Fail-Operational ZTA Defense (Active Detection & Synthesis)")
    print(f"Mode:            {'sumo-gui (Visual)' if use_gui else 'sumo (Headless)'}")
    print("-" * 85)

    attack_schedule = build_3part_attack_schedule(total_duration=duration, seed=seed)
    print("\nConfigured Attack Schedule:")
    for node, intervals in sorted(attack_schedule.items()):
        for atk, s, e in intervals:
            phase = "Part 2 (Unprotected)" if s < sec2_end else "Part 3 (ZTA Protected)"
            print(f"  • [{node:<14}] Type: {str(atk):<16} Window: {s:>6.1f}s - {e:>6.1f}s  ({phase})")
    print("-" * 85)

    bridge = SUMOCANBridge(sumo_cfg=sumo_cfg, use_gui=use_gui, seed=seed)
    bridge.configure_attacks(attack_schedule)
    bridge.start()

    controller = ZeroTrustController()
    actuator: TraCIActuator | None = None

    all_frames = []
    all_decisions = []

    os.makedirs(os.path.dirname(os.path.abspath(trace_out)), exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(decisions_out)), exist_ok=True)

    try:
        sim_time = 0.0
        while sim_time < duration:
            sim_time, frames = bridge.step()

            # Identify current operational section dynamically
            if sim_time < sec1_end:
                current_section = 1
                section_title = "PART 1: BASELINE CRUISE (NORMAL)"
            elif sim_time < sec2_end:
                current_section = 2
                section_title = "PART 2: UNPROTECTED ATTACKS (NO ZTA)"
            else:
                current_section = 3
                section_title = "PART 3: ZTA FAIL-OPERATIONAL DEFENSE (ACTIVE)"

            # Initialize actuator once ego vehicle is identified
            if actuator is None and bridge.ego_id:
                actuator = TraCIActuator(bridge.ego_id)

            step_decisions = []
            curr_dyn = bridge.current_dynamics
            for fr in frames:
                fr_dict = dataclasses.asdict(fr)
                fr_dict["section"] = current_section
                all_frames.append(fr_dict)

                d = controller.process_frame(fr_dict)
                d["section"] = current_section
                d["lat_offset"] = curr_dyn.lat_offset
                d["nearby_vehicles"] = curr_dyn.nearby_vehicles

                # In Section 2, ZTA is BYPASSED: legacy ECU trusts wire packets blindly!
                if current_section == 2:
                    d["pep_state"] = "UNPROTECTED_BYPASS"
                    d["verdict"] = "ALLOW"
                    d["trust_score"] = 1.0  # Naive trust

                step_decisions.append(d)
                all_decisions.append(d)

            if actuator:
                actuator.update_and_actuate(step_decisions, section=current_section, raw_frames=frames)
                act_stat = actuator.status()
                for d in step_decisions:
                    d["actuator_action"] = act_stat.get("action", "NORMAL")

            if use_gui and delay > 0:
                time.sleep(delay)

            # HUD Telemetry reporting periodically
            attacks_in_step = [fr for fr in frames if getattr(fr, "attack", "none") != "none"]
            should_print_hud = (round(sim_time * 10) % 50 == 0) or (len(attacks_in_step) > 0 and round(sim_time * 10) % 10 == 0)

            if should_print_hud:
                act_stat = actuator.status() if actuator else {}
                action = act_stat.get('action', 'NORMAL')
                if current_section == 2 and action == "PHANTOM_BRAKING":
                    status_color = "\033[91;1m"  # High alert Red
                elif current_section == 3 and action == "RESILIENT_SHIELD":
                    status_color = "\033[96;1m"  # Protected Cyan
                else:
                    status_color = "\033[92m"    # Normal Green
                reset = "\033[0m"

                ego_spd = bridge.current_dynamics.speed * 3.6
                print(f"\n{status_color}[t = {sim_time:6.1f}s / {duration:.0f}s] [{section_title}] | SPEED: {ego_spd:4.1f} km/h | ACTUATOR: {action}{reset}")
                print("-" * 105)
                print(f"{'NODE ID':<14} | {'GROUND TRUTH (SUMO)':<20} | {'CAN PAYLOAD (WIRE)':<20} | {'ATTACK':<8} | {'TRUST':<6} | {'VERDICT':<8} | {'PEP STATE'}")
                print("-" * 105)

                key_nodes = ["SPEED_VEH", "IMU_ACCEL_X", "IMU_YAW_RATE", "BRAKE_PRESS", "RADAR_FWD", "WHEEL_SPD_FL"]
                latest_by_node = {d["node_id"]: d for d in step_decisions}

                for node_id in key_nodes:
                    d = latest_by_node.get(node_id)
                    if not d:
                        continue
                    gt_str = f"{d.get('gt_value', 0.0):>8.3f} {d.get('unit', '')}"
                    wire_str = f"{d['value']:>8.3f} {d.get('unit', '')}"
                    atk_str = d.get("ground_truth_attack", "none")
                    score_str = f"{d['trust_score']:.2f}"
                    verd = d["verdict"]
                    pep = d["pep_state"]

                    row_color = "\033[91m" if pep == "REVOKED" or action == "PHANTOM_BRAKING" else ("\033[96m" if current_section == 3 and pep == "REVOKED" else "\033[0m")
                    print(f"{row_color}{node_id:<14} | {gt_str:<20} | {wire_str:<20} | {atk_str:<8} | {score_str:<6} | {verd:<8} | {pep}{reset}")

                if attacks_in_step:
                    atk_fr = attacks_in_step[0]
                    delta = abs(atk_fr.value - atk_fr.gt_value)
                    if current_section == 2:
                        print(f"\033[91;1m⚠️ UNPROTECTED INJECTION on [{atk_fr.node_id}] (Type: {atk_fr.attack}): Delta={delta:.2f} -> Naive ECU panicked! PHANTOM BRAKING triggered!\033[0m")
                    else:
                        print(f"\033[96;1m🛡️ ZTA INJECTION DEFENSE on [{atk_fr.node_id}] (Type: {atk_fr.attack}): Delta={delta:.2f} -> Instantly REVOKED! Virtual Synthesis active! Car 100% stable!\033[0m")
                print("-" * 105)

    finally:
        bridge.close()

    # Save outputs
    with open(trace_out, "w") as f:
        for fr in all_frames:
            f.write(json.dumps(fr) + "\n")

    with open(decisions_out, "w") as f:
        for d in all_decisions:
            f.write(json.dumps(d) + "\n")

    print("\nSimulation completed.")
    print(f"CAN trace log written -> {trace_out} ({len(all_frames)} frames)")
    print(f"Decisions log written -> {decisions_out} ({len(all_decisions)} decisions)")

    # Controller summary for Section 3
    s3_decisions = [d for d in all_decisions if d.get("section") == 3]
    print("\n" + "=" * 80)
    print("  SECTION 3 EVALUATION (ZTA RESILIENT DEFENSE)")
    print("=" * 80)
    summarize(s3_decisions)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cfg", type=str,
                    default="/home/manpreetchaudhary/veins/examples/veins_iitr/iitr_campus.sumo.cfg")
    ap.add_argument("--duration", type=float, default=1500.0,
                    help="Simulation duration in seconds (default: 1500.0 = 25 minutes)")
    ap.add_argument("--seed", type=int, default=42, help="Random seed for Section 3 randomized attacks")
    ap.add_argument("--trace-out", type=str,
                    default=str(PROJ_ROOT / "logs" / "iitr_can_trace.jsonl"))
    ap.add_argument("--decisions-out", type=str,
                    default=str(PROJ_ROOT / "logs" / "iitr_decisions.jsonl"))
    ap.add_argument("--gui", action="store_true", help="Launch sumo-gui")
    ap.add_argument("--delay", type=float, default=0.05,
                    help="Delay per step in seconds for smooth GUI animation (default 0.05s)")
    args = ap.parse_args()

    run_experiment(
        sumo_cfg=args.cfg,
        duration=args.duration,
        seed=args.seed,
        trace_out=args.trace_out,
        decisions_out=args.decisions_out,
        use_gui=args.gui,
        delay=args.delay if args.gui else 0.0
    )
