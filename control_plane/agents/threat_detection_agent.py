"""
Control Plane: Threat Detection Agent (Cyber-Physical Invariants & Consensus Engine)
====================================================================================
Correlates multi-source evidence, detects sensor spoofing, tampering, and physical faults.
Implements:
  - Multi-Dimensional Scale-Invariant Vector Cosine Collinearity.
  - Neutral Deadband Suppression (prevents noise dot-product false alarms).
  - Longitudinal Kinematic Consistency Group (Vehicle Speed, Wheel Speeds, IMU Accel-X).
  - Lateral Stability & Yaw Dynamics Group (Steering Angle, Yaw Rate, Rear Wheel Speed Diff).
  - 3-Way Byzantine Consensus Disambiguation.
"""

from __future__ import annotations
import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Any
import numpy as np


@dataclass
class ThreatReport:
    sensor_id: str
    is_anomaly: bool
    confidence: float
    failed_checks: List[str] = field(default_factory=list)
    threat_severity: str = "BENIGN"  # "BENIGN" | "SUSPICIOUS" | "CRITICAL"
    physical_evidence: Dict[str, Any] = field(default_factory=dict)
    consistency_indices: Dict[str, float] = field(default_factory=dict)


class ThreatDetectionAgent:
    """
    AI-Enabled Threat Detection Agent in the Control Plane.
    Fast-path execution evaluating kinematic laws and waveform collinearity.
    """

    def __init__(self,
                 wheelbase: float = 2.7,
                 track_width: float = 1.6,
                 steer_ratio: float = 15.0):
        self.wheelbase = wheelbase
        self.track_width = track_width
        self.steer_ratio = steer_ratio

    @staticmethod
    def cosine_similarity(v1: np.ndarray, v2: np.ndarray, deadband: float = 0.5) -> float:
        """
        Calculates scale-invariant waveform collinearity with neutral deadband handling.
        """
        min_len = min(len(v1), len(v2))
        if min_len < 3:
            return 1.0  # Warmup phase

        a1 = v1[-min_len:]
        a2 = v2[-min_len:]

        norm1 = np.linalg.norm(a1)
        norm2 = np.linalg.norm(a2)

        # Neutral deadband handling: if vehicle is cruising straight with tiny noise, return agreement
        if norm1 < deadband and norm2 < deadband:
            return 1.0
        if norm1 < 1e-6 or norm2 < 1e-6:
            return 0.0

        dot = np.dot(a1, a2)
        ci = dot / (norm1 * norm2)
        return float(np.clip(ci, -1.0, 1.0))

    def evaluate_longitudinal_kinematics(self,
                                        speed_windows: Dict[str, List[float]],
                                        accel_window: List[float],
                                        dt: float = 0.05) -> Dict[str, ThreatReport]:
        """
        Cross-verifies Vehicle Speed, 4 Wheel Speeds, and longitudinal IMU Accel-X.
        Speed Group = ['SPEED_VEH', 'WHEEL_SPD_FL', 'WHEEL_SPD_FR', 'WHEEL_SPD_RL', 'WHEEL_SPD_RR']
        """
        reports = {}
        speed_keys = list(speed_windows.keys())

        # Integrated velocity from IMU accelerometer
        if accel_window and len(accel_window) > 3:
            v_init = speed_windows.get('SPEED_VEH', [10.0])[0] if speed_windows else 10.0
            accel_arr = np.array(accel_window)
            v_integrated = v_init + np.cumsum(accel_arr) * dt
        else:
            v_integrated = None

        # Build pairwise cosine similarity matrix among speed sensors
        matrix_ci: Dict[str, List[float]] = {k: [] for k in speed_keys}
        for i in range(len(speed_keys)):
            for j in range(len(speed_keys)):
                if i != j:
                    k1, k2 = speed_keys[i], speed_keys[j]
                    arr1 = np.array(speed_windows[k1])
                    arr2 = np.array(speed_windows[k2])
                    ci = self.cosine_similarity(arr1, arr2, deadband=1.0)
                    matrix_ci[k1].append(ci)

        # If IMU acceleration is available, check agreement with derivative of speed
        accel_ci_scores = []
        if v_integrated is not None and 'SPEED_VEH' in speed_windows:
            arr_spd = np.array(speed_windows['SPEED_VEH'])
            if len(arr_spd) == len(v_integrated):
                imu_ci = self.cosine_similarity(arr_spd, v_integrated, deadband=1.5)
                accel_ci_scores.append(imu_ci)

        # Median peer speed consensus
        latest_vals = [float(speed_windows[k][-1]) for k in speed_keys if len(speed_windows[k]) > 0]
        med_spd = float(np.median(latest_vals)) if latest_vals else 12.0

        for k in speed_keys:
            cis = matrix_ci[k]
            mean_ci = float(np.mean(cis)) if cis else 1.0
            failed = []
            severity = "BENIGN"
            is_anomaly = False

            cur_v = float(speed_windows[k][-1]) if len(speed_windows[k]) > 0 else med_spd
            speed_deviation = abs(cur_v - med_spd)

            # Check 1: Multi-sensor median deviation (peer consensus)
            if speed_deviation > 3.5:
                failed.append("WHEEL_SPEED_DESYNC_PEER_DISCREPANCY")
                severity = "CRITICAL"
                is_anomaly = True
            elif cur_v < 1.0 and med_spd > 5.0:
                failed.append("ZERO_SPEED_HOLD_ANOMALY")
                severity = "CRITICAL"
                is_anomaly = True
            elif mean_ci < 0.70:
                failed.append("SPEED_WAVEFORM_DISCREPANCY")
                severity = "CRITICAL"
                is_anomaly = True
            elif mean_ci < 0.85 and speed_deviation > 2.0:
                failed.append("SPEED_TRANSIENT_DRIFT")
                severity = "SUSPICIOUS"
                is_anomaly = True

            reports[k] = ThreatReport(
                sensor_id=k,
                is_anomaly=is_anomaly,
                confidence=round(1.0 - mean_ci if is_anomaly else mean_ci, 3),
                failed_checks=failed,
                threat_severity=severity,
                physical_evidence={
                    "current_val": round(cur_v, 2),
                    "median_peer_speed": round(med_spd, 2),
                    "deviation": round(speed_deviation, 2),
                    "mean_ci": round(mean_ci, 4)
                },
                consistency_indices={k: round(mean_ci, 4)}
            )

        # Accel report
        if accel_window:
            accel_arr = np.array(accel_window)
            latest_a = float(accel_arr[-1])
            accel_failed = []
            accel_sev = "BENIGN"
            accel_anom = False

            if abs(latest_a) > 8.0:
                accel_failed.append("ACCEL_PHYSICAL_LIMIT_EXCEEDED")
                accel_sev = "CRITICAL"
                accel_anom = True
            elif latest_a < -7.0:
                accel_failed.append("PHANTOM_BRAKE_COMMAND_ANOMALY")
                accel_sev = "CRITICAL"
                accel_anom = True
            elif accel_ci_scores and accel_ci_scores[0] < 0.60:
                accel_failed.append("ACCEL_INTEGRATION_SPEED_CONTRADICTION")
                accel_sev = "CRITICAL"
                accel_anom = True

            reports['IMU_ACCEL_X'] = ThreatReport(
                sensor_id='IMU_ACCEL_X',
                is_anomaly=accel_anom,
                confidence=0.95 if accel_anom else 0.98,
                failed_checks=accel_failed,
                threat_severity=accel_sev,
                physical_evidence={"latest_accel": round(latest_a, 3)}
            )

        return reports

    def evaluate_lateral_stability(self,
                                   steer_window: List[float],
                                   yaw_window: List[float],
                                   speed_val: float,
                                   wheel_rr_window: Optional[List[float]] = None,
                                   wheel_rl_window: Optional[List[float]] = None) -> Dict[str, ThreatReport]:
        """
        3-Way Byzantine Consensus on Lateral Dynamics:
          Channel 1: Ackermann Kinematic Yaw Rate: omega_ack = (v / L) * tan(delta / K_steer)
          Channel 2: Gyroscopic Yaw Rate (Direct MEMS gyro)
          Channel 3: Differential Rear Wheel Speed: omega_diff = (v_RR - v_RL) / d_track
        All channels normalized to uniform physical unit: radians / second.
        """
        reports = {}
        arr_steer = np.array(steer_window)
        arr_yaw = np.array(yaw_window)

        # Ensure array alignment to rolling window length
        min_l = min(len(arr_steer), len(arr_yaw))
        if min_l < 3:
            # Buffer warmup: assume benign
            reports['STEER_ANGLE'] = ThreatReport(sensor_id='STEER_ANGLE', is_anomaly=False, confidence=0.99, failed_checks=[], threat_severity="BENIGN")
            reports['IMU_YAW_RATE'] = ThreatReport(sensor_id='IMU_YAW_RATE', is_anomaly=False, confidence=0.99, failed_checks=[], threat_severity="BENIGN")
            return reports

        arr_steer = arr_steer[-min_l:]
        arr_yaw = arr_yaw[-min_l:]

        # Channel 1: Steering Angle converted to Ackermann expected yaw rate (rad/s)
        speed_safe = max(speed_val, 1.0)
        steer_rad = np.radians(arr_steer / self.steer_ratio)
        arr_ack_yaw = (speed_safe / self.wheelbase) * np.tan(steer_rad)

        # Signal energy for active maneuver vs straight cruising
        rms_ack = float(np.sqrt(np.mean(arr_ack_yaw**2)))
        rms_gyro = float(np.sqrt(np.mean(arr_yaw**2)))
        is_active_curve = (rms_ack > 0.05 or rms_gyro > 0.05)

        if not is_active_curve:
            ci_steer_yaw = 1.0
        else:
            ci_steer_yaw = self.cosine_similarity(arr_ack_yaw, arr_yaw, deadband=0.03)

        # Differential wheel speed channel (Channel 3 in rad/s)
        latest_diff_yaw = 0.0
        if wheel_rr_window and wheel_rl_window:
            v_rr = float(wheel_rr_window[-1])
            v_rl = float(wheel_rl_window[-1])
            latest_diff_yaw = (v_rr - v_rl) / self.track_width

        # 3-Way Byzantine consensus on latest instantaneous yaw rate
        latest_ack = float(arr_ack_yaw[-1])
        latest_gyro = float(arr_yaw[-1])
        abs_yaw_err = abs(latest_ack - latest_gyro)

        steer_failed = []
        yaw_failed = []
        steer_sev = "BENIGN"
        yaw_sev = "BENIGN"
        steer_anom = False
        yaw_anom = False

        if abs_yaw_err > 0.06 or (is_active_curve and ci_steer_yaw < 0.60):
            # 3-Way voting using Channel 3 (Rear differential wheel speed):
            err_diff_gyro = abs(latest_diff_yaw - latest_gyro)
            err_diff_ack = abs(latest_diff_yaw - latest_ack)

            if err_diff_gyro < 0.04 and err_diff_ack > 0.05:
                # Wheel diff confirms Gyro, Steering is corrupt!
                steer_failed.append("STEERING_INJECTION_BYZANTINE_VOTE")
                steer_sev = "CRITICAL"
                steer_anom = True
            elif err_diff_ack < 0.04 and err_diff_gyro > 0.05:
                # Wheel diff confirms Steer, Gyro is corrupt!
                yaw_failed.append("YAW_SPOOFING_BYZANTINE_VOTE")
                yaw_sev = "CRITICAL"
                yaw_anom = True
            else:
                steer_failed.append("LATERAL_KINEMATIC_DISCREPANCY")
                yaw_failed.append("LATERAL_KINEMATIC_DISCREPANCY")
                steer_sev = "SUSPICIOUS"
                yaw_sev = "SUSPICIOUS"
                steer_anom = True
                yaw_anom = True

        reports['STEER_ANGLE'] = ThreatReport(
            sensor_id='STEER_ANGLE',
            is_anomaly=steer_anom,
            confidence=round(1.0 - ci_steer_yaw, 3) if steer_anom else 0.98,
            failed_checks=steer_failed,
            threat_severity=steer_sev,
            physical_evidence={"ci_steer_yaw": round(ci_steer_yaw, 3), "abs_yaw_err": round(abs_yaw_err, 4)}
        )

        reports['IMU_YAW_RATE'] = ThreatReport(
            sensor_id='IMU_YAW_RATE',
            is_anomaly=yaw_anom,
            confidence=round(1.0 - ci_steer_yaw, 3) if yaw_anom else 0.98,
            failed_checks=yaw_failed,
            threat_severity=yaw_sev,
            physical_evidence={"ci_steer_yaw": round(ci_steer_yaw, 3), "abs_yaw_err": round(abs_yaw_err, 4)}
        )

        return reports
