"""
Manufacturer Intent / policy rulebook for the ZTA Controller.

This is deliberately kept separate from sim/bus_sim.py: in the real
architecture, the manufacturer's policy intent is authored independently
of the sensors themselves (Fig.2's "Manufacturer Intent" box feeds the
PDP, not the sensors). The Policy Engine must make decisions using only
this rulebook + observed CAN traffic -- it never sees bus_sim.py's
ground-truth generator functions or attack labels.

Bounds/rates here intentionally mirror bus_sim.py's physical envelope
(that's the point -- it's the "spec sheet" a manufacturer would define
for these sensors), but nothing here references bus_sim internals.
"""

from dataclasses import dataclass, field


@dataclass
class NodePolicy:
    node_id: str
    signal: str
    bounds: tuple                 # (min, max) physically valid range
    max_rate_of_change: float     # max |delta value| per second
    expected_rate_hz: float       # nominal broadcast frequency
    rate_tolerance: float = 3.0   # allow up to Nx expected rate before FLOOD flag
    dropout_grace_periods: float = 4.0  # missed periods before DROPOUT flag
    is_boolean: bool = False      # discrete 0/1 signal -> enforce domain check


# Per-node manufacturer spec. Mirrors bus_sim.build_nodes() envelopes.
POLICY_TABLE: dict[str, NodePolicy] = {
    "SPEED_VEH":     NodePolicy("SPEED_VEH", "vehicle_speed", (0, 60), 8, 20),
    "IMU_ACCEL_X":   NodePolicy("IMU_ACCEL_X", "long_accel", (-12, 12), 28, 50),
    "IMU_YAW_RATE":  NodePolicy("IMU_YAW_RATE", "yaw_rate", (-90, 90), 250, 50),
    "STEER_ANGLE":   NodePolicy("STEER_ANGLE", "steering_angle", (-540, 540), 200, 20),
    "BRAKE_PRESS":   NodePolicy("BRAKE_PRESS", "brake_pressure", (0, 180), 100, 20),
    "THROTTLE_POS":  NodePolicy("THROTTLE_POS", "throttle_pct", (0, 100), 100, 20),
    "GPS_LAT":       NodePolicy("GPS_LAT", "latitude", (-90, 90), 0.001, 5),
    "GPS_LON":       NodePolicy("GPS_LON", "longitude", (-180, 180), 0.001, 5),
    "WHEEL_SPD_FL":  NodePolicy("WHEEL_SPD_FL", "wheel_speed", (0, 60), 8, 20),
    "WHEEL_SPD_FR":  NodePolicy("WHEEL_SPD_FR", "wheel_speed", (0, 60), 8, 20),
    "WHEEL_SPD_RL":  NodePolicy("WHEEL_SPD_RL", "wheel_speed", (0, 60), 8, 20),
    "WHEEL_SPD_RR":  NodePolicy("WHEEL_SPD_RR", "wheel_speed", (0, 60), 8, 20),
    "ENGINE_RPM":    NodePolicy("ENGINE_RPM", "rpm", (0, 7000), 2000, 20),
    "DOOR_FL":       NodePolicy("DOOR_FL", "door_open", (0, 1), 1, 2, is_boolean=True),
    "SEATBELT_DRV":  NodePolicy("SEATBELT_DRV", "seatbelt", (0, 1), 1, 2, is_boolean=True),
    "AIRBAG_STATUS": NodePolicy("AIRBAG_STATUS", "airbag_deployed", (0, 1), 1, 2, is_boolean=True),
    "CABIN_TEMP":    NodePolicy("CABIN_TEMP", "temperature", (-10, 60), 3, 1),
    "ENGINE_TEMP":   NodePolicy("ENGINE_TEMP", "temperature", (-10, 130), 5, 1),
    "LIDAR_FWD":     NodePolicy("LIDAR_FWD", "range", (0, 150), 120, 10),
    "RADAR_FWD":     NodePolicy("RADAR_FWD", "range", (0, 150), 120, 10),
    "ULTRASONIC_FL": NodePolicy("ULTRASONIC_FL", "range", (0, 4), 2, 10),
    "ULTRASONIC_RR": NodePolicy("ULTRASONIC_RR", "range", (0, 4), 2, 10),
    "BATTERY_V":     NodePolicy("BATTERY_V", "voltage", (9, 15), 0.5, 1),
    "TPMS_FL":       NodePolicy("TPMS_FL", "tire_pressure", (15, 50), 1, 0.5),
}

# Cross-sensor consistency groups: nodes whose values should track each
# other physically. Adapted from IEEE TDSC 2026 multi-dimensional verification.
CONSISTENCY_GROUPS: list[dict] = [
    {
        "name": "longitudinal_kinematics",
        "type": "longitudinal",
        "members": ["SPEED_VEH", "WHEEL_SPD_FL", "WHEEL_SPD_FR",
                    "WHEEL_SPD_RL", "WHEEL_SPD_RR", "IMU_ACCEL_X"],
        "tolerance": 3.0,   # m/s
    },
    {
        "name": "lateral_stability",
        "type": "lateral",
        "members": ["STEER_ANGLE", "IMU_YAW_RATE"],
        "tolerance": 8.0,   # deg/s yaw rate equivalence tolerance
    },
]

# Vehicular Chassis Kinematic Constants
WHEELBASE_L = 2.7       # meters (wheelbase between front and rear axles)
TRACK_WIDTH_D = 1.6     # meters (track width between left and right wheels)
STEER_RATIO = 15.0      # steering gear ratio (steering wheel angle to road wheel angle)

# IEEE TDSC 2026 Mathematical Parameters (Huang et al.)
TDSC_BETA = 4.0         # Tanh direct trust steepness parameter (Eq. 3)
TDSC_THETA_0 = 0.85     # Cosine similarity center threshold (Eq. 3)
TDSC_LAMBDA = 12.0      # Sigmoid rate-of-change sensitivity parameter (Eq. 5)
TDSC_MU = 0.25          # Sigmoid rate transition threshold (Eq. 5)
TDSC_DECAY_RHO = 0.15   # Historical exponential time-decay factor (Eq. 6)
TDSC_W_MIN = 6          # Minimum window size in frames during dynamic maneuvers (Eq. 8)
TDSC_W_MAX = 30         # Maximum window size in frames during steady cruise (Eq. 8)
TDSC_SIGMA_A1 = 0.20    # Acceleration std dev lower threshold (m/s^2) for cruise (Eq. 8)
TDSC_SIGMA_A2 = 1.20    # Acceleration std dev upper threshold (m/s^2) for maneuver (Eq. 8)

# Weights for combining individual check results into a graded trust score
CHECK_WEIGHTS = {
    "plausibility": 0.20,
    "rate_of_change": 0.20,
    "replay": 0.15,
    "consistency": 0.25,   # Elevated to reflect multi-dimensional TDSC verification
    "statistical": 0.10,
    "domain": 0.10,
}

# A check counts as "failed" for the rule-based verdict below this value.
FAIL_THRESHOLD = 0.5

# Rule-based verdict (failure-count consensus + dynamic trust integration):
#   0 checks failed, score >= ALLOW_SCORE_MIN  -> ALLOW
#   0 checks failed, score <  ALLOW_SCORE_MIN  -> FLAG   (slow drift / stealth ramp)
#   1 check failed                             -> FLAG
#   2+ checks failed or trust < 0.40           -> REVOKE
ALLOW_SCORE_MIN = 0.90
FLAG_TRUST_THRESHOLD = 0.70
REVOKE_TRUST_THRESHOLD = 0.40
