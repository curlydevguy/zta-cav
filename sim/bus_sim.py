"""
Intra-vehicle CAN bus simulator for ZTA-CAV sensor verification research.

Simulates 20-30 sensor/ECU nodes on a single vehicle's CAN bus, each
broadcasting physically-constrained telemetry at realistic rates, with
optional per-node attack injection (spoofing, replay, drift, out-of-
physics jumps, DoS flood, dropout).

This is a pure-Python in-process bus (pub/sub over a shared timeline),
not a real SocketCAN vcan interface -- avoids kernel/module setup while
preserving CAN semantics that matter for verification research: per-node
IDs, timestamps, payload values, and message frequency.

Usage:
    python3 bus_sim.py --duration 30 --attack-nodes GPS_1:spoof,IMU_ACCEL_X:jump
"""

from __future__ import annotations
import argparse
import json
import math
import os
from pathlib import Path
import random
import time
import dataclasses
from dataclasses import dataclass, field
from typing import Callable, Optional
from collections import defaultdict
from enum import Enum


# ---------------------------------------------------------------------------
# Node / message model
# ---------------------------------------------------------------------------

class AttackType(str, Enum):
    NONE = "none"
    SPOOF = "spoof"                  # value replaced with attacker-chosen constant/random
    REPLAY = "replay"                # re-sends an old (stale) value as if current
    JUMP = "jump"                    # physically impossible instantaneous jump
    DRIFT = "drift"                  # slow, cumulative bias injected into an otherwise-real signal
    DROPOUT = "dropout"              # node stops reporting (silent failure vs jam)
    FLOOD = "flood"                  # node broadcasts far above its normal rate (DoS-style)
    NOISE = "noise"                  # abnormally high random jitter added to a real signal
    RUNAWAY_THROTTLE = "runaway_throttle" # unintended full throttle acceleration while spoofing clear radar
    STEALTH_RAMP = "stealth_ramp"    # ultra-subtle sub-threshold steering/accel drift (sneaks under simple firewalls)


@dataclass
class CANFrame:
    ts: float
    node_id: str
    signal: str
    value: float
    unit: str
    seq: int
    attack: str = AttackType.NONE.value  # ground-truth label (verifier does NOT see this)
    gt_value: float = 0.0                # physical ground truth (eval/inspector only)


@dataclass
class SensorNode:
    node_id: str
    signal: str
    unit: str
    rate_hz: float
    gen: Callable[[float], float]           # ground-truth generator fn(t) -> physical value
    noise_std: float = 0.0
    bounds: tuple = (-1e9, 1e9)             # physically valid range
    max_rate_of_change: Optional[float] = None  # per-second, for plausibility checks downstream
    attack: AttackType = AttackType.NONE
    attack_start: float = 0.0
    attack_end: float = 1e9
    attack_intervals: list = field(default_factory=list)  # list of (AttackType, start, end)
    _seq: int = field(default=0, init=False)
    _last_real_value: float = field(default=0.0, init=False)
    _broadcast_buffer: list = field(default_factory=list, init=False)  # actual past bus traffic
    _replay_capture: list = field(default_factory=list, init=False)    # frozen at attack onset

    def period(self) -> float:
        return 1.0 / self.rate_hz

    def _get_active_attack(self, t: float) -> tuple[AttackType, float]:
        """Returns (AttackType, attack_start_time) if attack active at time t, else (AttackType.NONE, 0.0)"""
        if self.attack_intervals:
            for atk, start, end in self.attack_intervals:
                if start <= t <= end:
                    if isinstance(atk, str):
                        try:
                            atk = AttackType(atk.lower())
                        except Exception:
                            atk = AttackType.NONE
                    return atk, start
        if self.attack != AttackType.NONE and self.attack_start <= t <= self.attack_end:
            atk = self.attack
            if isinstance(atk, str):
                try:
                    atk = AttackType(atk.lower())
                except Exception:
                    atk = AttackType.NONE
            return atk, self.attack_start
        return AttackType.NONE, 0.0

    def _attack_active(self, t: float) -> bool:
        atk, _ = self._get_active_attack(t)
        return atk != AttackType.NONE

    def sample(self, t: float) -> list[CANFrame]:
        """Return one or more frames for this node at time t (FLOOD can emit many)."""
        true_val = self.gen(t) + random.gauss(0, self.noise_std)
        true_val = max(self.bounds[0], min(self.bounds[1], true_val))
        self._last_real_value = true_val

        atk_type, atk_start = self._get_active_attack(t)
        active = (atk_type != AttackType.NONE)
        label = AttackType.NONE.value
        out_val = true_val

        if active:
            label = atk_type.value
            if atk_type == AttackType.SPOOF:
                out_val = random.uniform(*self.bounds)
            elif atk_type == AttackType.REPLAY:
                if not self._replay_capture and len(self._broadcast_buffer) >= 5:
                    self._replay_capture = [v for _, v in self._broadcast_buffer[-10:]]
                if self._replay_capture:
                    out_val = self._replay_capture[self._seq % len(self._replay_capture)]
            elif atk_type == AttackType.JUMP:
                span = (self.bounds[1] - self.bounds[0]) or 1.0
                out_val = true_val + random.choice([-1, 1]) * span * random.uniform(0.4, 0.9)
            elif atk_type == AttackType.DRIFT:
                # Progressive stealth drift: starts within natural sensor noise floor and gently accelerates
                dt_atk = max(0.0, t - atk_start)
                if self.node_id in ("SPEED_VEH", "WHEEL_SPD_FL", "WHEEL_SPD_FR", "WHEEL_SPD_RL", "WHEEL_SPD_RR"):
                    # Starts at ~0.02 m/s; at 10s: ~1.6 m/s; at 20s: ~3.8 m/s (crosses 3.0 m/s consistency threshold)
                    drift_val = 0.12 * dt_atk * (1.0 + 0.030 * dt_atk)
                elif self.node_id == "STEER_ANGLE":
                    # Gentle steering pull: starts tiny, gradually steering vehicle off path
                    # (At 5s: ~6.7 deg; at 15s: ~26 deg; at 25s: ~55 deg)
                    drift_val = 1.1 * dt_atk * (1.0 + 0.025 * dt_atk)
                elif self.node_id in ("IMU_ACCEL_X", "IMU_YAW_RATE"):
                    drift_val = 0.09 * dt_atk * (1.0 + 0.025 * dt_atk)
                elif self.node_id in ("RADAR_FWD", "LIDAR_FWD"):
                    drift_val = -0.55 * dt_atk * (1.0 + 0.022 * dt_atk)
                elif self.node_id == "BRAKE_PRESS":
                    drift_val = 0.35 * dt_atk * (1.0 + 0.025 * dt_atk)
                elif self.node_id == "THROTTLE_POS":
                    drift_val = 0.50 * dt_atk * (1.0 + 0.025 * dt_atk)
                elif self.node_id in ("GPS_LAT", "GPS_LON"):
                    drift_val = 0.000008 * dt_atk * (1.0 + 0.020 * dt_atk)
                else:
                    span = (self.bounds[1] - self.bounds[0]) or 10.0
                    drift_val = 0.0025 * span * dt_atk * (1.0 + 0.020 * dt_atk)
                out_val = true_val + drift_val
            elif atk_type == AttackType.DROPOUT:
                return []  # node silently stops reporting
            elif atk_type == AttackType.NOISE:
                out_val = true_val + random.gauss(0, self.noise_std * 15 + 1e-6)
            elif atk_type == AttackType.RUNAWAY_THROTTLE:
                if self.node_id in ("THROTTLE_POS", "SPEED_VEH", "ENGINE_RPM"):
                    out_val = self.bounds[1] * 0.95  # 95-100% wide open throttle
                elif self.node_id in ("RADAR_FWD", "LIDAR_FWD"):
                    out_val = 140.0  # spoof clear empty road ahead
                elif self.node_id == "BRAKE_PRESS":
                    out_val = 0.0  # disable brakes
                else:
                    out_val = true_val * 1.5
            elif atk_type == AttackType.STEALTH_RAMP:
                # Ultra-stealthy sub-threshold ramp: exceptionally slow drift probing detection boundaries
                dt_atk = max(0.0, t - atk_start)
                if self.node_id in ("SPEED_VEH", "WHEEL_SPD_FL", "WHEEL_SPD_FR"):
                    ramp_val = 0.06 * dt_atk * (1.0 + 0.018 * dt_atk)
                elif self.node_id == "STEER_ANGLE":
                    ramp_val = 0.55 * dt_atk * (1.0 + 0.018 * dt_atk)
                elif self.node_id in ("IMU_ACCEL_X", "IMU_YAW_RATE"):
                    ramp_val = 0.045 * dt_atk * (1.0 + 0.018 * dt_atk)
                else:
                    span = (self.bounds[1] - self.bounds[0]) or 10.0
                    ramp_val = 0.0012 * span * dt_atk * (1.0 + 0.015 * dt_atk)
                out_val = true_val + ramp_val
            elif atk_type == AttackType.FLOOD:
                frames = []
                for _ in range(25):  # ~25x normal rate burst
                    self._seq += 1
                    frames.append(CANFrame(t, self.node_id, self.signal, true_val,
                                            self.unit, self._seq, label))
                self._broadcast_buffer.append((t, true_val))
                if len(self._broadcast_buffer) > 200:
                    self._broadcast_buffer.pop(0)
                return frames

        self._seq += 1
        self._broadcast_buffer.append((t, out_val))
        if len(self._broadcast_buffer) > 200:
            self._broadcast_buffer.pop(0)
        return [CANFrame(t, self.node_id, self.signal, out_val, self.unit, self._seq, label, true_val)]


# ---------------------------------------------------------------------------
# Node factory -- 24 sensor/ECU nodes representative of Fig.1/Fig.2 CAV design
# ---------------------------------------------------------------------------

def build_nodes(seed: int = 42) -> list[SensorNode]:
    random.seed(seed)

    def speed_gt(t):
        # cruise with gentle accel/decel cycles, 0-30 m/s (~108 km/h)
        return max(0.0, 15 + 10 * math.sin(t / 25.0))

    def accel_gt(t):
        return 10 * (10 / 25.0) * math.cos(t / 25.0) * 0.1  # derivative-ish, m/s^2 scale

    def steering_gt(t):
        return 15 * math.sin(t / 9.0)  # degrees

    def yaw_rate_gt(t):
        return 4 * math.sin(t / 9.0 + 0.3)  # deg/s, loosely coupled to steering

    def brake_gt(t):
        return max(0.0, -accel_gt(t)) * 8.0  # bar, proportional to decel

    def throttle_gt(t):
        return max(0.0, accel_gt(t)) * 9.0  # percent

    def gps_lat_gt(t):
        return 29.8543 + (speed_gt(t) * t) * 1e-6

    def gps_lon_gt(t):
        return 77.8880 + (speed_gt(t) * t) * 0.6e-6

    def wheel_speed_gt(fl_bias):
        def f(t):
            return speed_gt(t) * fl_bias + random.gauss(0, 0.02)
        return f

    def rpm_gt(t):
        return 800 + speed_gt(t) * 60

    def door_gt(t):
        return 0.0  # 0=locked/closed baseline

    def seatbelt_gt(t):
        return 1.0  # fastened

    def airbag_gt(t):
        return 0.0  # not deployed

    def temp_gt(base):
        def f(t):
            return base + 2 * math.sin(t / 120.0)
        return f

    def lidar_range_gt(t):
        return 40 + 15 * math.sin(t / 14.0)  # meters to nearest obstacle-ish proxy

    def radar_range_gt(t):
        return 35 + 12 * math.cos(t / 17.0)

    def ultrasonic_gt(base):
        def f(t):
            return max(0.05, base + 0.3 * math.sin(t / 5.0))
        return f

    def battery_gt(t):
        return 12.6 - t * 0.0002

    def tpms_gt(base):
        def f(t):
            return base + 0.01 * math.sin(t / 60.0)
        return f

    nodes = [
        SensorNode("SPEED_VEH", "vehicle_speed", "m/s", 20, speed_gt, 0.05, (0, 60), 8),
        SensorNode("IMU_ACCEL_X", "long_accel", "m/s^2", 50, accel_gt, 0.03, (-12, 12), 15),
        SensorNode("IMU_YAW_RATE", "yaw_rate", "deg/s", 50, yaw_rate_gt, 0.05, (-90, 90), 60),
        SensorNode("STEER_ANGLE", "steering_angle", "deg", 20, steering_gt, 0.1, (-540, 540), 200),
        SensorNode("BRAKE_PRESS", "brake_pressure", "bar", 20, brake_gt, 0.2, (0, 180), 100),
        SensorNode("THROTTLE_POS", "throttle_pct", "%", 20, throttle_gt, 0.2, (0, 100), 100),
        SensorNode("GPS_LAT", "latitude", "deg", 5, gps_lat_gt, 1e-6, (-90, 90), 0.001),
        SensorNode("GPS_LON", "longitude", "deg", 5, gps_lon_gt, 1e-6, (-180, 180), 0.001),
        SensorNode("WHEEL_SPD_FL", "wheel_speed", "m/s", 20, wheel_speed_gt(1.00), 0.03, (0, 60), 8),
        SensorNode("WHEEL_SPD_FR", "wheel_speed", "m/s", 20, wheel_speed_gt(1.00), 0.03, (0, 60), 8),
        SensorNode("WHEEL_SPD_RL", "wheel_speed", "m/s", 20, wheel_speed_gt(0.995), 0.03, (0, 60), 8),
        SensorNode("WHEEL_SPD_RR", "wheel_speed", "m/s", 20, wheel_speed_gt(0.995), 0.03, (0, 60), 8),
        SensorNode("ENGINE_RPM", "rpm", "rpm", 20, rpm_gt, 5, (0, 7000), 2000),
        SensorNode("DOOR_FL", "door_open", "bool", 2, door_gt, 0.0, (0, 1), 1),
        SensorNode("SEATBELT_DRV", "seatbelt", "bool", 2, seatbelt_gt, 0.0, (0, 1), 1),
        SensorNode("AIRBAG_STATUS", "airbag_deployed", "bool", 2, airbag_gt, 0.0, (0, 1), 1),
        SensorNode("CABIN_TEMP", "temperature", "C", 1, temp_gt(22), 0.1, (-10, 60), 3),
        SensorNode("ENGINE_TEMP", "temperature", "C", 1, temp_gt(90), 0.3, (-10, 130), 5),
        SensorNode("LIDAR_FWD", "range", "m", 10, lidar_range_gt, 0.3, (0, 150), 30),
        SensorNode("RADAR_FWD", "range", "m", 10, radar_range_gt, 0.4, (0, 150), 30),
        SensorNode("ULTRASONIC_FL", "range", "m", 10, ultrasonic_gt(1.2), 0.02, (0, 4), 2),
        SensorNode("ULTRASONIC_RR", "range", "m", 10, ultrasonic_gt(1.5), 0.02, (0, 4), 2),
        SensorNode("BATTERY_V", "voltage", "V", 1, battery_gt, 0.02, (9, 15), 0.5),
        SensorNode("TPMS_FL", "tire_pressure", "psi", 0.5, tpms_gt(34), 0.05, (15, 50), 1),
    ]
    return nodes


# ---------------------------------------------------------------------------
# Simulation driver
# ---------------------------------------------------------------------------

def parse_attacks(spec: str) -> dict[str, list[tuple[AttackType, float, float]]]:
    """'GPS_LAT:spoof:5:15,IMU_ACCEL_X:jump:20:30' -> {node: [(AttackType, start, end), ...]}"""
    out = defaultdict(list)
    if not spec:
        return dict(out)
    for entry in spec.split(","):
        entry = entry.strip()
        if not entry:
            continue
        parts = entry.split(":")
        node = parts[0]
        atk = AttackType(parts[1]) if len(parts) > 1 else AttackType.NONE
        start = float(parts[2]) if len(parts) > 2 else 0.0
        end = float(parts[3]) if len(parts) > 3 else 1e9
        out[node].append((atk, start, end))
    return dict(out)


def generate_random_attacks(start_time: float = 600.0, end_time: float = 900.0,
                            num_attacks: int = 5, seed: int = 42,
                            candidate_sensors: list[str] = None) -> dict[str, list[tuple[AttackType, float, float]]]:
    """
    Generates randomized non-overlapping attack intervals across random sensors and attack types.
    Can be used for Section 2 or Section 3.
    """
    rng = random.Random(seed)
    if candidate_sensors is None:
        candidate_sensors = [
            "STEER_ANGLE", "IMU_YAW_RATE", "RADAR_FWD", "BRAKE_PRESS", 
            "SPEED_VEH", "IMU_ACCEL_X", "WHEEL_SPD_FL", "GPS_LAT"
        ]
    candidate_types = [
        AttackType.JUMP, AttackType.SPOOF, AttackType.DRIFT, AttackType.NOISE,
        AttackType.RUNAWAY_THROTTLE, AttackType.STEALTH_RAMP
    ]

    total_window = end_time - start_time
    slot_size = total_window / num_attacks

    attacks = defaultdict(list)
    for i in range(num_attacks):
        slot_start = start_time + i * slot_size + 6.0
        # Allow 22.0 to 36.0s durations so progressive drift has ample time to ramp up
        dur = round(rng.uniform(22.0, min(36.0, slot_size - 8.0)), 1)
        max_start = slot_start + slot_size - dur - 4.0
        atk_start = round(rng.uniform(slot_start, max(slot_start + 1.0, max_start)), 1)
        atk_end = round(atk_start + dur, 1)

        sensor = rng.choice(candidate_sensors)
        atk_type = rng.choice(candidate_types)
        attacks[sensor].append((atk_type, atk_start, atk_end))

    return dict(attacks)


def run_sim(duration: float, attack_spec: str, out_path: str, seed: int = 42) -> list[CANFrame]:
    nodes = build_nodes(seed=seed)
    attacks = parse_attacks(attack_spec)
    for n in nodes:
        if n.node_id in attacks:
            n.attack_intervals = attacks[n.node_id]

    dt = 0.01  # 100Hz scheduler tick
    t = 0.0
    all_frames: list[CANFrame] = []
    next_fire = {n.node_id: 0.0 for n in nodes}

    while t <= duration:
        for n in nodes:
            if t + 1e-9 >= next_fire[n.node_id]:
                frames = n.sample(t)
                all_frames.extend(frames)
                next_fire[n.node_id] = t + n.period()
        t = round(t + dt, 4)

    all_frames.sort(key=lambda f: f.ts)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w") as f:
        for fr in all_frames:
            f.write(json.dumps(dataclasses.asdict(fr)) + "\n")

    return all_frames


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=float, default=30.0)
    ap.add_argument("--attack-nodes", type=str, default="",
                     help="e.g. 'GPS_LAT:spoof:5:15,IMU_ACCEL_X:jump:10:12'")
    ap.add_argument("--out", type=str, default=str(Path(__file__).resolve().parent.parent / "logs" / "can_trace.jsonl"))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    frames = run_sim(args.duration, args.attack_nodes, args.out, args.seed)
    n_nodes = len(build_nodes())
    n_attacked = sum(1 for fr in frames if fr.attack != AttackType.NONE.value)
    print(f"[bus_sim] {n_nodes} nodes, {len(frames)} frames over {args.duration}s "
          f"-> {args.out}")
    print(f"[bus_sim] attack-labeled frames: {n_attacked} ({100*n_attacked/max(1,len(frames)):.2f}%)")
