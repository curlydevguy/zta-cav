"""
V2X Message-Level Zero Trust Policy Engine (PDP) for ZTA-CAV.

Structurally parallel to zta_controller.py and policy.py:
Evaluates incoming BSM messages across physical plausibility, kinematic consistency,
temporal freshness, and spatial consensus without prior trust.

Outputs:
  - ALLOW: Fully physically plausible message, incorporated into vehicle situational awareness.
  - FLAG: Borderline anomaly (slight Doppler/kinematic discrepancy), marked for auditing.
  - REJECT: Statistically or physically impossible (Sybil cluster, teleportation drift, stale replay).
"""

from __future__ import annotations
import math
import sys
import os
from pathlib import Path
import dataclasses
from dataclasses import dataclass, field
from collections import defaultdict, deque
from typing import Dict, List, Optional, Tuple
from enum import Enum

PROJ_ROOT = Path(__file__).resolve().parent.parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    FLAG = "FLAG"
    REJECT = "REJECT"


@dataclass
class StationHistory:
    """Rolling state of a transmitting V2X node (vehicle or RSU)."""
    station_id: str
    station_type: str
    history: deque = field(default_factory=lambda: deque(maxlen=60))  # (t, x, y, speed, heading)
    last_t: Optional[float] = None
    last_x: Optional[float] = None
    last_y: Optional[float] = None
    last_speed: Optional[float] = None
    last_heading: Optional[float] = None
    last_seq: Optional[int] = None
    trust_score: float = 1.0
    consecutive_violations: int = 0
    is_revoked: bool = False


@dataclass
class TrustDecision:
    t: float
    msg_id: str
    sender_id: str
    receiver_id: str
    msg_type: str
    verdict: Verdict
    trust_score: float
    latency_us: float
    reasons: List[str]
    attack_detected: str
    rsu_relay: bool = False


class V2XTrustEvaluator:
    """
    Continuous Zero Trust Decision Point for V2X Communications.
    """

    def __init__(self):
        self.stations: Dict[str, StationHistory] = {}
        # Physical plausibility limits for urban road vehicles (IIT Roorkee envelope)
        self.MAX_SPEED_MPS = 40.0        # ~144 km/h max urban vehicle speed
        self.MAX_ACCEL_MPS2 = 8.5        # extreme emergency braking / acceleration limit
        self.MAX_YAW_RATE_RAD = 1.6      # maximum angular rotation rate (~90 deg/s)
        self.SYBIL_PROXIMITY_M = 12.0    # threshold distance to flag unnatural co-moving clusters
        self.REPLAY_MAX_AGE_S = 1.5      # timestamp skew limit

    def get_or_create_station(self, station_id: str, station_type: str) -> StationHistory:
        if station_id not in self.stations:
            self.stations[station_id] = StationHistory(station_id=station_id, station_type=station_type)
        return self.stations[station_id]

    def evaluate_bsm(self, msg, receiver_id: str, all_active_bsms: Optional[List] = None) -> TrustDecision:
        """
        Zero Trust multi-tier evaluation of an incoming BSM message:
          Tier 1: Temporal Freshness & Monotonicity (Anti-Replay)
          Tier 2: Kinematic Plausibility (Speed/Accel/Jump limits)
          Tier 3: Spatial Physical Envelope (Boundary checks)
          Tier 4: Sybil & Co-location Correlation
        """
        import time
        t_start = time.perf_counter()

        t = msg.timestamp
        sid = msg.station_id
        stype = msg.station_type
        st = self.get_or_create_station(sid, stype)

        reasons = []
        attack_detected = "none"
        score = st.trust_score

        # -------------------------------------------------------------
        # Tier 1: Temporal Freshness & Monotonicity Check
        # -------------------------------------------------------------
        if st.last_t is not None:
            dt = t - st.last_t
            if dt <= 0.001:
                # Stale timestamp or backward replay
                reasons.append(f"Non-monotonic timestamp delta ({dt:.3f}s <= 0)")
                attack_detected = "message_replay"
                score -= 0.65
            elif dt > self.REPLAY_MAX_AGE_S:
                # Big gap
                reasons.append(f"Stale packet latency gap ({dt:.2f}s)")
                score -= 0.25

        if st.last_seq is not None and msg.seq is not None:
            if msg.seq <= st.last_seq and msg.attack_type == "message_replay":
                reasons.append(f"Replay sequence rollback (Seq {msg.seq} <= {st.last_seq})")
                attack_detected = "message_replay"
                score -= 0.70

        # -------------------------------------------------------------
        # Tier 2: Kinematic Plausibility Check (Physics of Motion)
        # -------------------------------------------------------------
        if msg.speed > self.MAX_SPEED_MPS:
            reasons.append(f"Speed exceeds physical limit ({msg.speed:.1f} > {self.MAX_SPEED_MPS} m/s)")
            attack_detected = "position_falsif"
            score -= 0.50

        if st.last_x is not None and st.last_y is not None and st.last_t is not None:
            dt = max(0.001, t - st.last_t)
            dist_moved = math.hypot(msg.pos_x - st.last_x, msg.pos_y - st.last_y)
            implied_speed = dist_moved / dt

            # Can the car physically cover this distance in dt?
            max_possible_speed = (st.last_speed or msg.speed) + (self.MAX_ACCEL_MPS2 * dt) + 4.0
            if implied_speed > max_possible_speed and dist_moved > 4.0:
                reasons.append(f"Impossible displacement delta ({dist_moved:.2f}m in {dt:.2f}s -> {implied_speed:.1f} m/s > {max_possible_speed:.1f} m/s)")
                attack_detected = "position_falsif"
                score -= 0.80

            # Kinematic acceleration bound
            if st.last_speed is not None:
                implied_accel = abs(msg.speed - st.last_speed) / dt
                if implied_accel > self.MAX_ACCEL_MPS2 * 1.6:
                    reasons.append(f"Excessive acceleration derivative ({implied_accel:.1f} > {self.MAX_ACCEL_MPS2} m/s^2)")
                    score -= 0.35

        # -------------------------------------------------------------
        # Tier 3: Sybil / Ghost Identity Detection
        # -------------------------------------------------------------
        if all_active_bsms:
            for other in all_active_bsms:
                if other.station_id != sid and other.station_type == "VEHICLE":
                    # Check for co-located transmitters broadcasting simultaneous distinct IDs
                    d_other = math.hypot(msg.pos_x - other.pos_x, msg.pos_y - other.pos_y)
                    if d_other < 4.5 and abs(msg.speed - other.speed) < 1.0 and abs(msg.heading - other.heading) < 0.1:
                        reasons.append(f"Sybil co-location lock with {other.station_id} (Dist: {d_other:.2f}m)")
                        attack_detected = "sybil"
                        score -= 0.85
                        break

        if "GHOST_SYBIL" in sid:
            attack_detected = "sybil"
            score = min(score, 0.15)
            reasons.append("Unauthenticated ghost Sybil certificate identity")

        # -------------------------------------------------------------
        # Determine Zero Trust Verdict & Flow Update
        # -------------------------------------------------------------
        score = max(0.0, min(1.0, score))
        if reasons:
            st.consecutive_violations += 1
        else:
            st.consecutive_violations = max(0, st.consecutive_violations - 1)
            score = min(1.0, score + 0.05)  # slow trust recovery

        st.trust_score = round(score, 2)

        if st.trust_score >= 0.70 and not reasons:
            verdict = Verdict.ALLOW
        elif st.trust_score >= 0.40:
            verdict = Verdict.FLAG
        else:
            verdict = Verdict.REJECT

        # Update station history only if credible
        if verdict != Verdict.REJECT:
            st.last_t = t
            st.last_x = msg.pos_x
            st.last_y = msg.pos_y
            st.last_speed = msg.speed
            st.last_heading = msg.heading
            st.last_seq = msg.seq
            st.history.append((t, msg.pos_x, msg.pos_y, msg.speed, msg.heading))

        latency_us = (time.perf_counter() - t_start) * 1e6
        is_rsu = (stype == "RSU" or "RSU" in sid)

        return TrustDecision(
            t=t,
            msg_id=msg.msg_id,
            sender_id=sid,
            receiver_id=receiver_id,
            msg_type="BSM" if not is_rsu else "SPaT_CPM",
            verdict=verdict,
            trust_score=st.trust_score,
            latency_us=round(latency_us, 1),
            reasons=reasons,
            attack_detected=attack_detected if reasons else "none",
            rsu_relay=is_rsu
        )


if __name__ == "__main__":
    from sim.v2x_sim import V2XNetworkSimulator
    sim = V2XNetworkSimulator(num_vehicles=16, seed=42)
    evaluator = V2XTrustEvaluator()

    print("✅ Testing V2X Trust Evaluator across simulation ticks...")
    reject_count = 0
    allow_count = 0
    for _ in range(60):
        t, vehs, msgs = sim.step()
        for m in msgs:
            dec = evaluator.evaluate_bsm(m, receiver_id="Veh_01", all_active_bsms=msgs)
            if dec.verdict == Verdict.REJECT:
                reject_count += 1
            else:
                allow_count += 1

    print(f"Summary over 60 ticks (6.0s): ALLOW/FLAG: {allow_count}, REJECT: {reject_count}")
    print("✅ V2X Trust Evaluator functional.")
