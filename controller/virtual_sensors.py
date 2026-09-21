"""
Virtual Sensor Synthesizer: Computes clean physical fallback estimates
from redundant, uncompromised CAN sensor nodes when an attacked node is revoked.
Implements Fail-Operational Cyber-Physical Resilience (ISO 26262 ASIL-D).
"""

from __future__ import annotations
import math
from typing import Optional


class VirtualSensorSynthesizer:
    """Reconstructs true physical values from cross-sensor kinematic redundancy."""

    def __init__(self):
        # Rolling state for kinematic derivation
        self.last_wheel_speed: Optional[float] = None
        self.last_wheel_ts: Optional[float] = None
        self.last_clean_lat: Optional[float] = None
        self.last_clean_lon: Optional[float] = None
        self.last_gps_ts: Optional[float] = None

    def synthesize(self, node_id: str, ts: float, current_bus_snapshot: dict[str, float]) -> float:
        """
        Given a revoked node_id, compute synthetic estimate using other healthy nodes.
        `current_bus_snapshot` contains latest verified values of all nodes.
        """
        # 1. IMU_ACCEL_X (Longitudinal Acceleration)
        # Synthesize from wheel speed derivative: a = dv / dt
        if node_id == "IMU_ACCEL_X":
            wheel_spd = current_bus_snapshot.get("SPEED_VEH", current_bus_snapshot.get("WHEEL_SPD_FL", 0.0))
            if self.last_wheel_speed is not None and self.last_wheel_ts is not None:
                dt = max(1e-4, ts - self.last_wheel_ts)
                synth_accel = (wheel_spd - self.last_wheel_speed) / dt
                # Clamp to chassis physical traction envelope [-8.0, 4.0]
                synth_accel = max(-8.0, min(4.0, synth_accel))
            else:
                synth_accel = 0.0
            self.last_wheel_speed = wheel_spd
            self.last_wheel_ts = ts
            return round(synth_accel, 4)

        # 2. WHEEL_SPD_FL / FR / RL / RR
        # Synthesize from median of the remaining healthy wheels
        if node_id.startswith("WHEEL_SPD_"):
            other_wheels = [
                current_bus_snapshot[k] for k in ["WHEEL_SPD_FL", "WHEEL_SPD_FR", "WHEEL_SPD_RL", "WHEEL_SPD_RR"]
                if k in current_bus_snapshot and k != node_id
            ]
            if other_wheels:
                other_wheels.sort()
                median_spd = other_wheels[len(other_wheels) // 2]
                return round(median_spd, 3)
            return round(current_bus_snapshot.get("SPEED_VEH", 0.0), 3)

        # 3. GPS_LAT / GPS_LON (Navigation Coordinates)
        # Synthesize using Dead Reckoning from vehicle speed and heading
        if node_id in ("GPS_LAT", "GPS_LON"):
            speed = current_bus_snapshot.get("SPEED_VEH", 0.0)
            heading_deg = current_bus_snapshot.get("IMU_YAW_RATE", 0.0)  # coarse angle approximation
            heading_rad = math.radians(heading_deg)
            dt = max(1e-3, ts - (self.last_gps_ts or ts))

            # 1 deg lat ~= 111,320 meters
            if self.last_clean_lat is not None and self.last_clean_lon is not None:
                delta_meters_y = speed * math.cos(heading_rad) * dt
                delta_meters_x = speed * math.sin(heading_rad) * dt
                synth_lat = self.last_clean_lat + (delta_meters_y / 111320.0)
                synth_lon = self.last_clean_lon + (delta_meters_x / (111320.0 * math.cos(math.radians(self.last_clean_lat))))
            else:
                synth_lat = current_bus_snapshot.get("GPS_LAT", 29.865)
                synth_lon = current_bus_snapshot.get("GPS_LON", 77.896)

            self.last_clean_lat = synth_lat
            self.last_clean_lon = synth_lon
            self.last_gps_ts = ts
            return round(synth_lat if node_id == "GPS_LAT" else synth_lon, 6)

        # 4. STEER_ANGLE
        # Synthesize from yaw rate and speed (Ackermann kinematics: yaw_rate ~= (v / L) * delta)
        if node_id == "STEER_ANGLE":
            speed = max(1.0, current_bus_snapshot.get("SPEED_VEH", 10.0))
            yaw_rate = current_bus_snapshot.get("IMU_YAW_RATE", 0.0)
            wheelbase_L = 2.7  # standard sedan wheelbase (meters)
            synth_steer = math.degrees(math.atan((wheelbase_L * math.radians(yaw_rate)) / speed))
            return round(max(-500.0, min(500.0, synth_steer * 4.0)), 2)

        # Default fallback: return current vehicle speed or last known baseline
        return current_bus_snapshot.get(node_id, 0.0)

    def update_ground_truth_cache(self, node_id: str, ts: float, val: float):
        """Cache verified clean readings to keep dead-reckoning anchors fresh."""
        if node_id == "SPEED_VEH":
            self.last_wheel_speed = val
            self.last_wheel_ts = ts
        elif node_id == "GPS_LAT":
            self.last_clean_lat = val
            self.last_gps_ts = ts
        elif node_id == "GPS_LON":
            self.last_clean_lon = val
            self.last_gps_ts = ts
