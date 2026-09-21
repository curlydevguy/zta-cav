"""
TraCI Actuator: Enforces Zero Trust Policy Enforcement Point (PEP) verdicts
directly onto the simulated vehicle in SUMO (IIT Roorkee campus road network).
"""

from __future__ import annotations
import sys
import os

SUMO_TOOLS = "/usr/share/sumo/tools"
if SUMO_TOOLS not in sys.path and os.path.exists(SUMO_TOOLS):
    sys.path.append(SUMO_TOOLS)

import traci


class TraCIActuator:
    """Translates high-level PEP states into physical SUMO vehicle actions."""

    CRITICAL_NODES = {
        "SPEED_VEH", "IMU_ACCEL_X", "IMU_YAW_RATE", "STEER_ANGLE",
        "BRAKE_PRESS", "GPS_LAT", "GPS_LON", "WHEEL_SPD_FL", "WHEEL_SPD_FR"
    }

    def __init__(self, ego_id: str):
        self.ego_id = ego_id
        self.current_action = "NORMAL"
        self.revoked_nodes = set()
        self.quarantined_nodes = set()

    def update_and_actuate(self, decisions: list[dict], section: int = 3, raw_frames: list = None):
        vehs = traci.vehicle.getIDList()
        if self.ego_id not in vehs:
            return

        if section == 1:
            # SECTION 1: Baseline normal operation (No attacks, No ZTA)
            traci.vehicle.setSpeedMode(self.ego_id, 32)
            traci.vehicle.setSpeed(self.ego_id, 13.89)
            if self.current_action != "NORMAL":
                self.current_action = "NORMAL"
                traci.vehicle.setColor(self.ego_id, (0, 220, 80, 255))
            return

        if section == 2:
            # SECTION 2: Unprotected vehicle under attack (NO ZTA)
            # The naive legacy ECU consumes raw sensor payloads without verification!
            attack_types = []
            attack_nodes = []
            if raw_frames:
                for fr in raw_frames:
                    fr_atk = getattr(fr, "attack", "none") if hasattr(fr, "attack") else fr.get("attack", "none")
                    if fr_atk != "none":
                        attack_types.append(fr_atk)
                        attack_nodes.append(getattr(fr, "node_id", "") if hasattr(fr, "node_id") else fr.get("node_id", ""))
            elif decisions:
                for d in decisions:
                    if d.get("ground_truth_attack", "none") != "none":
                        attack_types.append(d["ground_truth_attack"])
                        attack_nodes.append(d.get("node_id", ""))

            has_attack = len(attack_types) > 0
            is_lateral_attack = any(n in ("STEER_ANGLE", "IMU_YAW_RATE", "WHEEL_SPD_FL", "WHEEL_SPD_FR") for n in attack_nodes)
            is_longitudinal_attack = any(n in ("RADAR_FWD", "BRAKE_PRESS", "SPEED_VEH", "IMU_ACCEL_X") for n in attack_nodes)

            has_runaway = any(t == "runaway_throttle" for t in attack_types) or any(n == "THROTTLE_POS" for n in attack_nodes)
            has_drift = any(t in ("drift", "stealth_ramp") for t in attack_types)

            if has_attack:
                if not hasattr(self, "_atk_step_count"):
                    self._atk_step_count = 0
                self._atk_step_count += 1
                dt_atk = self._atk_step_count * 0.1  # 10Hz step

                if has_runaway:
                    # UNINTENDED SUDDEN ACCELERATION: Throttle stuck wide open, radar blinded!
                    traci.vehicle.setSpeedMode(self.ego_id, 0)
                    traci.vehicle.setSpeed(self.ego_id, 24.0)  # Surges to 86.4 km/h!
                    self.current_action = "RUNAWAY_ACCEL"
                    traci.vehicle.setColor(self.ego_id, (255, 0, 120, 255))  # High-risk Magenta
                elif has_drift and is_lateral_attack:
                    # PROGRESSIVE LATERAL DRIFT: Vehicle slowly, continuously creeps off centerline over time!
                    self.current_action = "PROGRESSIVE_LANE_DRIFT"
                    traci.vehicle.setColor(self.ego_id, (255, 180, 0, 255))  # Amber Warning
                    # Lat drift creeps smoothly from 0.05m up to 1.85m (drifting onto shoulder)
                    lat_drift = min(1.85, 0.06 * dt_atk * (1.0 + 0.03 * dt_atk))
                    try:
                        traci.vehicle.setLaneChangeMode(self.ego_id, 0)
                        traci.vehicle.setLateralLanePosition(self.ego_id, lat_drift)
                    except Exception:
                        pass
                elif has_drift and is_longitudinal_attack:
                    # PROGRESSIVE SPEED / RADAR DRIFT: Slow creeping deceleration over time
                    self.current_action = "PROGRESSIVE_SPEED_DRIFT"
                    traci.vehicle.setColor(self.ego_id, (255, 140, 0, 255))
                    creeping_speed = max(4.5, 13.89 - 0.35 * dt_atk * (1.0 + 0.02 * dt_atk))
                    traci.vehicle.setSpeedMode(self.ego_id, 0)
                    traci.vehicle.setSpeed(self.ego_id, creeping_speed)
                elif is_lateral_attack:
                    # Sudden spoofed steering / yaw jump:
                    # Vehicle swerves laterally across lanes!
                    self.current_action = "LATERAL_SWERVE"
                    traci.vehicle.setColor(self.ego_id, (255, 100, 0, 255))  # Orange-Red alert
                    try:
                        traci.vehicle.setLaneChangeMode(self.ego_id, 0)
                        traci.vehicle.setLateralLanePosition(self.ego_id, 1.8)
                    except Exception:
                        pass
                elif is_longitudinal_attack:
                    # False obstacle / false brake / false jerk causes severe PHANTOM BRAKING!
                    traci.vehicle.setSpeedMode(self.ego_id, 0)
                    traci.vehicle.slowDown(self.ego_id, 2.5, 2.0)
                    self.current_action = "PHANTOM_BRAKING"
                    traci.vehicle.setColor(self.ego_id, (255, 40, 0, 255))  # Bright Red
                else:
                    self.current_action = "SENSOR_CORRUPTED"
                    traci.vehicle.setColor(self.ego_id, (255, 80, 0, 255))

                try:
                    traci.vehicle.highlight(self.ego_id, (255, 40, 0, 255), size=32, alphaMax=220, duration=0.5)
                except Exception:
                    pass
            else:
                self._atk_step_count = 0
                traci.vehicle.setSpeedMode(self.ego_id, 32)
                traci.vehicle.setSpeed(self.ego_id, 13.89)
                try:
                    # Re-center laterally when attack stops
                    traci.vehicle.setLateralLanePosition(self.ego_id, 0.0)
                except Exception:
                    pass
                if self.current_action != "NORMAL":
                    self.current_action = "NORMAL"
                    traci.vehicle.setColor(self.ego_id, (0, 220, 80, 255))
            return

        # SECTION 3: ZTA FAIL-OPERATIONAL DEFENSE
        if not decisions:
            return

        for d in decisions:
            node = d["node_id"]
            pep = d["pep_state"]

            if pep == "REVOKED":
                self.revoked_nodes.add(node)
                self.quarantined_nodes.discard(node)
            elif pep == "QUARANTINED":
                if node not in self.revoked_nodes:
                    self.quarantined_nodes.add(node)
            else:  # ACTIVE
                self.revoked_nodes.discard(node)
                self.quarantined_nodes.discard(node)

        has_critical_revoke = bool(self.revoked_nodes.intersection(self.CRITICAL_NODES))
        has_critical_quarantine = bool(self.quarantined_nodes.intersection(self.CRITICAL_NODES))

        if has_critical_revoke or has_critical_quarantine:
            # FAIL-OPERATIONAL RESILIENT SHIELD:
            # Virtual Sensor Synthesizer actively masks the attacked sensor.
            # Vehicle maintains centered lane tracking and steady cruise at 50 km/h!
            traci.vehicle.setSpeedMode(self.ego_id, 32)
            traci.vehicle.setSpeed(self.ego_id, 13.89)  # Normal uninterrupted 50 km/h driving
            try:
                # Maintain zero lateral drift (perfect lane centering)
                traci.vehicle.setLateralLanePosition(self.ego_id, 0.0)
            except Exception:
                pass
            if self.current_action != "RESILIENT_SHIELD":
                self.current_action = "RESILIENT_SHIELD"
                traci.vehicle.setColor(self.ego_id, (0, 240, 255, 255))
            try:
                # Cyan protective forcefield ring
                traci.vehicle.highlight(self.ego_id, (0, 240, 255, 255), size=24, alphaMax=180, duration=0.5)
            except Exception:
                pass
        else:
            # Normal autonomous operation
            traci.vehicle.setSpeedMode(self.ego_id, 32)
            traci.vehicle.setSpeed(self.ego_id, 13.89)
            try:
                traci.vehicle.setLateralLanePosition(self.ego_id, 0.0)
            except Exception:
                pass
            if self.current_action != "NORMAL":
                self.current_action = "NORMAL"
                traci.vehicle.setColor(self.ego_id, (0, 220, 80, 255))

    def status(self) -> dict:
        return {
            "action": self.current_action,
            "revoked_count": len(self.revoked_nodes),
            "revoked_nodes": sorted(list(self.revoked_nodes)),
            "quarantined_count": len(self.quarantined_nodes),
            "quarantined_nodes": sorted(list(self.quarantined_nodes)),
        }
