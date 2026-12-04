"""
Control Plane: Policy Information Point (PIP) (NIST SP 800-207)
==============================================================
Central repository of contextual information for policy evaluation:
  - Sensor & ECU specifications and physical topology.
  - Historical behavioral baselines and noise distributions.
  - Dynamic vehicle operational states (Speed, Steering, Gear, Mode).
  - Environmental context (Road grade, surface adhesion, campus limits).
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any


@dataclass
class ECUProfile:
    ecu_id: str
    can_id: int
    criticality: str               # "ASIL-D" | "ASIL-B" | "QM"
    authorized_sensors: List[str]
    max_update_frequency_hz: float
    physical_bounds: Dict[str, Tuple[float, float]]


class PolicyInformationPoint:
    """
    NIST SP 800-207 Policy Information Point (PIP).
    Provides structured vehicle context to the Policy Engine.
    """

    def __init__(self):
        # Physical chassis topology
        self.chassis_constants = {
            "wheelbase_m": 2.7,
            "track_width_m": 1.6,
            "steering_ratio": 15.0,
            "curb_weight_kg": 1650.0,
            "campus_speed_limit_mps": 9.72,  # 35 km/h on IIT Roorkee campus
            "max_emergency_decel_mps2": 9.5
        }

        # Registered ECU profiles
        self.ecu_profiles: Dict[str, ECUProfile] = {
            "ECU_STEER": ECUProfile(
                ecu_id="ECU_STEER", can_id=0x140, criticality="ASIL-D",
                authorized_sensors=["STEER_ANGLE"],
                max_update_frequency_hz=50.0,
                physical_bounds={"STEER_ANGLE": (-540.0, 540.0)}
            ),
            "ECU_IMU": ECUProfile(
                ecu_id="ECU_IMU", can_id=0x200, criticality="ASIL-D",
                authorized_sensors=["IMU_ACCEL_X", "IMU_YAW_RATE"],
                max_update_frequency_hz=100.0,
                physical_bounds={"IMU_ACCEL_X": (-12.0, 8.0), "IMU_YAW_RATE": (-2.5, 2.5)}
            ),
            "ECU_WHEELS": ECUProfile(
                ecu_id="ECU_WHEELS", can_id=0x300, criticality="ASIL-D",
                authorized_sensors=["SPEED_VEH", "WHEEL_SPD_FL", "WHEEL_SPD_FR", "WHEEL_SPD_RL", "WHEEL_SPD_RR"],
                max_update_frequency_hz=50.0,
                physical_bounds={"speed": (0.0, 50.0)}
            )
        }

        # Dynamic vehicle state
        self.vehicle_state = {
            "speed_mps": 0.0,
            "yaw_rate_rads": 0.0,
            "operational_mode": "AUTONOMOUS_CRUISE",
            "active_faults": []
        }

    def update_vehicle_state(self, state: Dict[str, Any]):
        self.vehicle_state.update(state)

    def get_context(self) -> Dict[str, Any]:
        return {
            "chassis": self.chassis_constants,
            "state": self.vehicle_state,
            "profiles": self.ecu_profiles
        }
