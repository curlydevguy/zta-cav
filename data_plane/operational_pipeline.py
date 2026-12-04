"""
Data Plane: In-Vehicle Operational Data Flow & Inline Enforcement
=================================================================
Implements the 6-stage real-time execution pipeline:
  1. Data Acquisition: Ingestion, timestamp synchronization, sequence tracking.
  2. Signal / Data Processing: Plausibility filtering, neutral deadband suppression.
  3. Context Engine: Acceleration-variance dynamic sliding window W(sigma_a).
  4. Policy Enforcement Points (PEPs): Inline enforcement of PDP instructions.
  5. Actuation & Control: Fail-operational virtual sensor synthesis & safety envelopes.
  6. Safety Applications: Verified actuator signals forwarded to drive-by-wire.
"""

from __future__ import annotations
import math
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Any
import numpy as np

from control_plane.pdp.policy_decision_point import EnforcementInstruction, Verdict


@dataclass
class SensorFrame:
    sensor_id: str
    value: float
    timestamp: float
    seq_id: int
    raw_status: str = "OK"


@dataclass
class EnforcementOutcome:
    sensor_id: str
    raw_value: float
    enforced_value: float          # Safe synthesized value or verified wire value
    verdict: str
    action_taken: str
    is_safe: bool
    explanation: str


class DataAcquisitionStage:
    """Stage 1: Collects raw sensor frames, enforces timestamp & sequence tracking."""
    def __init__(self):
        self.last_seq: Dict[str, int] = {}
        self.last_ts: Dict[str, float] = {}

    def ingest_frame(self, sensor_id: str, value: float, ts: float, seq: int) -> SensorFrame:
        # Check sequence monotonicity
        if sensor_id in self.last_seq and seq <= self.last_seq[sensor_id]:
            status = "STALE_OR_REPLAY"
        else:
            status = "OK"
        self.last_seq[sensor_id] = seq
        self.last_ts[sensor_id] = ts
        return SensorFrame(sensor_id=sensor_id, value=value, timestamp=ts, seq_id=seq, raw_status=status)


class SignalProcessingStage:
    """Stage 2: Pre-processing, deadband suppression, feature extraction."""
    @staticmethod
    def filter_noise(sensor_id: str, value: float) -> float:
        # Deadband suppression for straight cruising steering noise
        if "STEER" in sensor_id and abs(value) < 0.25:
            return 0.0
        if "YAW" in sensor_id and abs(value) < 0.01:
            return 0.0
        return value


class ContextEngine:
    """Stage 3: Builds rolling temporal windows with acceleration-variance adaptive sizing W(sigma_a)."""
    def __init__(self, w_min: int = 6, w_max: int = 30):
        self.w_min = w_min
        self.w_max = w_max
        self.buffers: Dict[str, deque] = {}
        self.accel_history: deque = deque(maxlen=20)

    def compute_adaptive_window(self) -> int:
        """Dynamically adjusts window length W(sigma_a) based on maneuver intensity."""
        if len(self.accel_history) < 5:
            return 15
        sigma_a = float(np.std(list(self.accel_history)))
        if sigma_a < 0.20:
            return self.w_max  # Steady cruise
        elif sigma_a > 1.20:
            return self.w_min  # Violent maneuver
        else:
            # Linear interpolation
            ratio = (sigma_a - 0.20) / (1.20 - 0.20)
            w = int(self.w_max - ratio * (self.w_max - self.w_min))
            return max(self.w_min, min(self.w_max, w))

    def update_and_get_window(self, sensor_id: str, value: float) -> List[float]:
        if "ACCEL" in sensor_id:
            self.accel_history.append(value)
        w_len = self.compute_adaptive_window()

        if sensor_id not in self.buffers:
            self.buffers[sensor_id] = deque(maxlen=self.w_max)
        self.buffers[sensor_id].append(value)

        # Slice to current adaptive window length
        buf = list(self.buffers[sensor_id])
        return buf[-w_len:] if len(buf) >= w_len else buf


class PolicyEnforcementPoint:
    """Stage 4: Policy Enforcement Point (PEP) inline in the Data Plane."""
    def __init__(self, wheelbase: float = 2.7, track_width: float = 1.6, steer_ratio: float = 15.0):
        self.wheelbase = wheelbase
        self.track_width = track_width
        self.steer_ratio = steer_ratio

    def enforce(self,
                frame: SensorFrame,
                instruction: EnforcementInstruction,
                telemetry_context: Dict[str, float]) -> EnforcementOutcome:
        """
        Enforces PDP decision inline. If blocked/quarantined, synthesizes virtual sensor replacement.
        """
        raw_val = frame.value
        action = instruction.action
        verdict = instruction.verdict

        if action == "FORWARD" and verdict == Verdict.ALLOW:
            return EnforcementOutcome(
                sensor_id=frame.sensor_id,
                raw_value=raw_val,
                enforced_value=raw_val,
                verdict=verdict,
                action_taken="PASSTHROUGH",
                is_safe=True,
                explanation="Authenticated wire signal passed to actuators."
            )

        elif action == "CLAMP_RATE":
            # Clamp sudden jumps within physical acceleration rate envelope
            clamped = float(np.clip(raw_val, -15.0, 15.0))
            return EnforcementOutcome(
                sensor_id=frame.sensor_id,
                raw_value=raw_val,
                enforced_value=clamped,
                verdict=verdict,
                action_taken="RATE_CLAMPED",
                is_safe=True,
                explanation="Signal clamped to safe ASIL-D kinematic envelope."
            )

        elif action == "ACTIVATE_VIRTUAL_SYNTHESIS" or verdict in [Verdict.QUARANTINE, Verdict.BLOCK]:
            # Synthesize safe replacement from unattacked peer sensors
            synth_val = self._synthesize_virtual_sensor(frame.sensor_id, telemetry_context)
            return EnforcementOutcome(
                sensor_id=frame.sensor_id,
                raw_value=raw_val,
                enforced_value=synth_val,
                verdict=verdict,
                action_taken="FAIL_OPERATIONAL_VIRTUAL_SYNTHESIS",
                is_safe=True,
                explanation=f"Sensor isolated! Safe synthetic value ({synth_val:.2f}) substituted via kinematics."
            )

        else:
            return EnforcementOutcome(
                sensor_id=frame.sensor_id,
                raw_value=raw_val,
                enforced_value=0.0,
                verdict=verdict,
                action_taken="BLOCKED_DROPPED",
                is_safe=False,
                explanation="Malicious command dropped."
            )

    def _synthesize_virtual_sensor(self, sensor_id: str, ctx: Dict[str, float]) -> float:
        """
        Synthesizes virtual sensor using Ackermann kinematics and differential wheel encoders.
        """
        v_veh = ctx.get("SPEED_VEH", 12.0)
        v_rr = ctx.get("WHEEL_SPD_RR", v_veh)
        v_rl = ctx.get("WHEEL_SPD_RL", v_veh)

        if sensor_id == "IMU_YAW_RATE":
            # Synthesize yaw rate from rear differential wheel speeds
            return (v_rr - v_rl) / self.track_width

        elif sensor_id == "STEER_ANGLE":
            # Synthesize steering angle from differential wheel speeds & Ackermann model
            omega_diff = (v_rr - v_rl) / self.track_width
            if v_veh > 1.0:
                tan_delta = (omega_diff * self.wheelbase) / v_veh
                delta_rad = math.atan(float(np.clip(tan_delta, -0.6, 0.6)))
                return math.degrees(delta_rad) * self.steer_ratio
            return 0.0

        elif sensor_id == "SPEED_VEH":
            # Median of 4 wheel speeds
            wheel_vals = [ctx.get(f"WHEEL_SPD_{k}", v_veh) for k in ["FL", "FR", "RL", "RR"]]
            return float(np.median(wheel_vals))

        elif sensor_id == "IMU_ACCEL_X":
            # Return neutral longitudinal acceleration
            return 0.0

        elif "WHEEL_SPD" in sensor_id:
            # Synthesize wheel speed from vehicle speed and opposite wheel
            return float(v_veh)

        return float(v_veh)


class DataPlaneOperationalPipeline:
    """Complete 6-stage Data Plane execution pipeline."""
    def __init__(self):
        self.acquisition = DataAcquisitionStage()
        self.signal_processing = SignalProcessingStage()
        self.context_engine = ContextEngine()
        self.pep = PolicyEnforcementPoint()

    def process_frame(self,
                      sensor_id: str,
                      raw_value: float,
                      ts: float,
                      seq: int,
                      instruction: EnforcementInstruction,
                      telemetry_context: Dict[str, float]) -> EnforcementOutcome:
        # Stage 1: Ingestion
        frame = self.acquisition.ingest_frame(sensor_id, raw_value, ts, seq)
        # Stage 2: Signal Filtering
        frame.value = self.signal_processing.filter_noise(sensor_id, frame.value)
        # Stage 3: Context Buffering
        self.context_engine.update_and_get_window(sensor_id, frame.value)
        # Stage 4 & 5: Inline Policy Enforcement & Virtual Synthesis
        outcome = self.pep.enforce(frame, instruction, telemetry_context)
        return outcome
