"""
Zero Trust Controller for intra-vehicle CAV -- implements paper Fig.2/Fig.3.

Components (mapped onto the paper's architecture):
  Context Manager (CM)  -> ContextManager: maintains rolling per-node
                            state (history, last-seen ts, rate tracking),
                            runs the four sensor-verification checks, and
                            produces context reports (this is where
                            "Context Check & Device Fingerprinting" lives).
  Policy Engine (PE)     -> PolicyEngine: combines CM's check results
                            (weighted per policy.py) into a trust score
                            and a verdict, per manufacturer-intent
                            thresholds. This is step (2) in Fig.2.
  Policy Administrator   -> PolicyAdministrator: translates a verdict
  (PA)                      into enforcement intent (ALLOW / QUARANTINE /
                            REVOKE + reason).
  Compiler                -> compiles PA's intent into a PEP-specific
                            instruction and pushes it.
  PEP Agent               -> PEPAgent: one per node; holds that node's
                            current flow state (ACTIVE/REVOKED) and
                            enforces it -- a revoked node's frames are
                            dropped going forward until policy allows it
                            back, mirroring Fig.3's continuous context
                            check + revoke-on-violation loop.

Reads sim/logs/can_trace.jsonl (produced by bus_sim.py) as a stand-in for
live CAN traffic, replays it frame-by-frame through CM -> PE -> PA ->
Compiler -> PEP, and logs every decision. Ground-truth `attack` labels are
used ONLY in the final evaluation summary -- the verification logic never
reads them.
"""

from __future__ import annotations
import argparse
import json
import math
import time
import dataclasses
from dataclasses import dataclass, field
from collections import defaultdict, deque
from statistics import mean, pstdev
from pathlib import Path

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from controller.policy import (POLICY_TABLE, CONSISTENCY_GROUPS, CHECK_WEIGHTS,
                                FAIL_THRESHOLD, ALLOW_SCORE_MIN,
                                WHEELBASE_L, TRACK_WIDTH_D, STEER_RATIO,
                                TDSC_BETA, TDSC_THETA_0, TDSC_LAMBDA, TDSC_MU,
                                TDSC_DECAY_RHO, TDSC_W_MIN, TDSC_W_MAX,
                                TDSC_SIGMA_A1, TDSC_SIGMA_A2, REVOKE_TRUST_THRESHOLD,
                                FLAG_TRUST_THRESHOLD)


def cosine_similarity(v1: list[float], v2: list[float]) -> float:
    """Computes normalized cosine similarity CI_ij between vectors v1 and v2 (Huang et al., Eq. 2)."""
    if not v1 or not v2:
        return 1.0
    k = min(len(v1), len(v2))
    if k < 2:
        return 1.0
    a = v1[-k:]
    b = v2[-k:]
    dot = sum(x * y for x, y in zip(a, b))
    norm1 = math.sqrt(sum(x * x for x in a))
    norm2 = math.sqrt(sum(y * y for y in b))

    # Boundary handling for vehicle at rest or straight heading
    if norm1 < 1e-3 and norm2 < 1e-3:
        return 1.0  # Perfect agreement (both near zero)
    if (norm1 < 1e-3 and norm2 > 0.5) or (norm2 < 1e-3 and norm1 > 0.5):
        return 0.0  # Acute contradiction (one stationary, one active)
    if norm1 < 1e-6 or norm2 < 1e-6:
        return 0.5  # Indeterminate noise floor

    sim = dot / (norm1 * norm2)
    return max(-1.0, min(1.0, sim))


# ---------------------------------------------------------------------------
# Context Manager
# ---------------------------------------------------------------------------

@dataclass
class NodeState:
    # trusted_history only accumulates frames the PDP later verdicts ALLOW,
    # so an in-progress attack can't drag its own detection baseline along
    # with it (see ContextManager.commit()).
    trusted_history: deque = field(default_factory=lambda: deque(maxlen=100))  # (ts, value)
    last_ts: float | None = None
    last_value: float | None = None
    recent_frame_times: deque = field(default_factory=lambda: deque(maxlen=200))  # for rate calc
    value_seen: set = field(default_factory=set)  # rounded values seen (replay heuristic)
    rolling_series: deque = field(default_factory=lambda: deque(maxlen=TDSC_W_MAX)) # (ts, value)


class ContextManager:
    """Maintains rolling state per node and runs the raw verification checks."""

    def __init__(self):
        self.state: dict[str, NodeState] = defaultdict(NodeState)
        self.latest_by_group_member: dict[str, tuple[float, float]] = {}  # node -> (ts, value)
        self.accel_history: deque = deque(maxlen=TDSC_W_MAX)

    def _compute_adaptive_window(self) -> int:
        """
        Acceleration-variance adaptive sliding window W(sigma_a) (Huang et al., Eq. 8).
        Steady cruise -> W_max (high statistical confidence, low false alarm)
        Dynamic maneuver / cornering -> W_min (high agility, fast attack detection)
        """
        if len(self.accel_history) < 5:
            return TDSC_W_MAX
        vals = [v for _, v in self.accel_history]
        sigma_a = pstdev(vals) if len(vals) > 1 else 0.0

        if sigma_a < TDSC_SIGMA_A1:
            return TDSC_W_MAX
        elif sigma_a > TDSC_SIGMA_A2:
            return TDSC_W_MIN
        else:
            fraction = (sigma_a - TDSC_SIGMA_A1) / max(1e-5, (TDSC_SIGMA_A2 - TDSC_SIGMA_A1))
            w = TDSC_W_MAX - int(fraction * (TDSC_W_MAX - TDSC_W_MIN))
            return max(TDSC_W_MIN, min(TDSC_W_MAX, w))

    def update_and_check(self, frame: dict) -> dict:
        node_id = frame["node_id"]
        ts, value = frame["ts"], frame["value"]
        policy = POLICY_TABLE.get(node_id)
        st = self.state[node_id]

        # Record into rolling series
        st.rolling_series.append((ts, value))
        if node_id == "IMU_ACCEL_X":
            self.accel_history.append((ts, value))
        self.latest_by_group_member[node_id] = (ts, value)

        checks = {}

        # 1. Physical plausibility -----------------------------------------
        if policy is None:
            checks["plausibility"] = 1.0  # unknown node: no rule to violate on this axis
        else:
            lo, hi = policy.bounds
            checks["plausibility"] = 1.0 if lo <= value <= hi else 0.0

        # 2. Rate-of-change plausibility -------------------------------------
        if st.last_ts is not None and policy is not None:
            dt = max(ts - st.last_ts, 1e-6)
            rate = abs(value - st.last_value) / dt
            checks["rate_of_change"] = 1.0 if rate <= policy.max_rate_of_change else 0.0
        else:
            checks["rate_of_change"] = 1.0  # no prior sample yet

        # 3. Replay detection -------------------------------------------------
        rounded = round(value, 6)
        at_boundary = (policy is not None and
                       (rounded == round(policy.bounds[0], 6) or rounded == round(policy.bounds[1], 6)))
        if (rounded in st.value_seen and st.last_value is not None
                and rounded != round(st.last_value, 6) and not at_boundary):
            checks["replay"] = 0.0
        else:
            checks["replay"] = 1.0
        st.value_seen.add(rounded)
        if len(st.value_seen) > 500:
            st.value_seen = set(list(st.value_seen)[-300:])

        # 4. Statistical baseline deviation -------------------------------------
        if len(st.trusted_history) >= 10:
            vals = [v for _, v in st.trusted_history]
            span = (policy.bounds[1] - policy.bounds[0]) if policy else 10.0
            sigma_floor = max(0.40, span * 0.02)
            mu, sigma = mean(vals), max(sigma_floor, pstdev(vals))
            z = abs(value - mu) / sigma
            checks["statistical"] = 1.0 if z <= 6.0 else max(0.0, 1.0 - (z - 6.0) / 10.0)
        else:
            checks["statistical"] = 1.0

        # 5. Multi-dimensional cross-sensor consistency (TDSC 2026) ------------
        checks["consistency"] = self._multidimensional_consistency(node_id, ts, value)

        # 6. Domain check (discrete/boolean signals should sit at 0 or 1) ------
        if policy is not None and policy.is_boolean:
            checks["domain"] = 1.0 if min(abs(value - 0), abs(value - 1)) <= 0.05 else 0.0
        else:
            checks["domain"] = 1.0

        # Rate/flood tracking (informational; folded into verdict separately)
        st.recent_frame_times.append(ts)
        st.last_ts, st.last_value = ts, value

        return checks

    def commit(self, node_id: str, ts: float, value: float, verdict: str) -> None:
        """Called after the PE verdict is known. Only frames the PDP trusts
        (ALLOW) get folded into the statistical baseline."""
        if verdict == "ALLOW":
            self.state[node_id].trusted_history.append((ts, value))

    def _multidimensional_consistency(self, node_id: str, ts: float, value: float) -> float:
        # Initial warm-up grace period: allow buffers to populate
        if ts < 0.5:
            return 1.0

        w_len = self._compute_adaptive_window()
        scores = []

        for grp in CONSISTENCY_GROUPS:
            if node_id not in grp["members"]:
                continue

            grp_type = grp.get("type", "longitudinal")
            if grp_type == "longitudinal":
                # Longitudinal Kinematics Verification
                ci_list = []
                st_node = self.state[node_id]
                vals_node = [v for _, v in list(st_node.rolling_series)[-w_len:]]

                # Speed peers: SPEED_VEH and 4 wheel speeds
                speed_nodes = ["SPEED_VEH", "WHEEL_SPD_FL", "WHEEL_SPD_FR", "WHEEL_SPD_RL", "WHEEL_SPD_RR"]
                if node_id in speed_nodes:
                    for peer_id in speed_nodes:
                        if peer_id == node_id:
                            continue
                        p_series = self.state[peer_id].rolling_series
                        p_vals = [v for _, v in list(p_series)[-w_len:]]
                        if len(p_vals) >= 4 and len(vals_node) >= 4:
                            ci_list.append(cosine_similarity(vals_node, p_vals))

                    # Speed consensus: 5-node redundant consensus verifies speed independently
                    pass

                elif node_id == "IMU_ACCEL_X":
                    # For IMU_ACCEL_X: compare mean acceleration against SPEED_VEH derivative
                    spd_pairs = list(self.state["SPEED_VEH"].rolling_series)[-w_len:]
                    node_pairs = list(st_node.rolling_series)[-w_len:]
                    if len(spd_pairs) >= 6 and len(node_pairs) >= 4:
                        dt_span = max(0.10, spd_pairs[-1][0] - spd_pairs[-6][0])
                        a_spd = (spd_pairs[-1][1] - spd_pairs[-6][1]) / dt_span
                        a_imu = value
                        diff_a = abs(a_spd - a_imu)
                        s_accel = 1.0 if diff_a <= 3.0 else max(0.0, 1.0 - (diff_a - 3.0) / 4.0)
                        scores.append(s_accel)

                # Consensus median & residual check for longitudinal speed
                peers_recent = []
                for m in speed_nodes:
                    if m == node_id:
                        continue
                    entry = self.latest_by_group_member.get(m)
                    if entry and abs(entry[0] - ts) < 1.0:
                        peers_recent.append(entry[1])
                if peers_recent and node_id in speed_nodes:
                    med = sorted(peers_recent + [value])[len(peers_recent + [value]) // 2]
                    dev = abs(value - med)
                    # Calibrated drift detection threshold: 0.60 m/s (~2.2 km/h)
                    s_scalar = 1.0 if dev <= 0.60 else max(0.0, 1.0 - (dev - 0.60) / 1.20)
                else:
                    s_scalar = 1.0

                # Mean Cosine Similarity & Tanh Direct Trust (Eq. 3)
                if ci_list:
                    mean_ci = mean(ci_list)
                    t_direct = (1.0 + math.tanh(TDSC_BETA * (mean_ci - 0.50))) / 2.0
                    scores.append(min(t_direct, s_scalar))
                else:
                    scores.append(s_scalar)

            elif grp_type == "lateral":
                # Lateral Stability & Yaw Dynamics (Bicycle kinematics + z-score baseline disambiguation)
                if node_id in ("STEER_ANGLE", "IMU_YAW_RATE"):
                    st_entry = self.latest_by_group_member.get("STEER_ANGLE")
                    imu_entry = self.latest_by_group_member.get("IMU_YAW_RATE")
                    if st_entry and imu_entry and abs(st_entry[0] - ts) < 0.5 and abs(imu_entry[0] - ts) < 0.5:
                        st_val = st_entry[1]
                        imu_val = imu_entry[1]
                        # Scale-invariant / Ackermann ratio: 4.0 / 15.0
                        w_st = st_val * (4.0 / 15.0)
                        diff_lat = abs(w_st - imu_val)

                        if diff_lat <= 2.2:
                            scores.append(1.0)
                        else:
                            # Disambiguate which node is deviating from its trusted statistical baseline
                            st_hist = [v for _, v in self.state["STEER_ANGLE"].trusted_history]
                            imu_hist = [v for _, v in self.state["IMU_YAW_RATE"].trusted_history]
                            z_st = abs(st_val - mean(st_hist)) / max(1.0, pstdev(st_hist)) if len(st_hist) >= 5 else 0.0
                            z_imu = abs(imu_val - mean(imu_hist)) / max(0.5, pstdev(imu_hist)) if len(imu_hist) >= 5 else 0.0

                            penalty = max(0.0, 1.0 - (diff_lat - 2.2) / 3.5)
                            if node_id == "STEER_ANGLE":
                                scores.append(penalty if z_st >= z_imu else 1.0)
                            else:
                                scores.append(penalty if z_imu > z_st else 1.0)

        if not scores:
            return 1.0
        return min(scores)

    def flood_check(self, node_id: str, now_ts: float) -> float:
        policy = POLICY_TABLE.get(node_id)
        st = self.state[node_id]
        if policy is None or len(st.recent_frame_times) < 5:
            return 1.0
        window = [t for t in st.recent_frame_times if now_ts - t <= 1.0]
        observed_hz = len(window)
        if observed_hz > policy.expected_rate_hz * policy.rate_tolerance:
            return 0.0
        return 1.0

    def dropout_check(self, node_id: str, now_ts: float) -> bool:
        policy = POLICY_TABLE.get(node_id)
        st = self.state[node_id]
        if policy is None or st.last_ts is None:
            return False
        expected_period = 1.0 / policy.expected_rate_hz
        return (now_ts - st.last_ts) > expected_period * policy.dropout_grace_periods


# ---------------------------------------------------------------------------
# Policy Engine
# ---------------------------------------------------------------------------

class PolicyEngine:
    """Combines CM check results into a trust score + verdict (Fig.2 step 2).
    Implements Dynamic Rate-of-Change Sigmoid Trust Fusion (Huang et al., Eq. 4-6).
    """

    def __init__(self):
        self.node_trust: dict[str, float] = defaultdict(lambda: 1.0)
        self.node_trust_history: dict[str, deque] = defaultdict(lambda: deque(maxlen=30))

    def evaluate(self, node_id_or_checks, checks=None, flood_ok: float = 1.0) -> tuple[float, str, list[str]]:
        if isinstance(node_id_or_checks, dict):
            node_id = "UNKNOWN"
            checks = node_id_or_checks
            flood_ok = 1.0
        else:
            node_id = str(node_id_or_checks)
            checks = checks or {}

        score = 0.0
        reasons = []
        failed = 0
        for check_name, weight in CHECK_WEIGHTS.items():
            val = checks.get(check_name, 1.0)
            score += val * weight
            if val < FAIL_THRESHOLD:
                failed += 1
                reasons.append(f"{check_name}={val:.2f}")
        if flood_ok < 1.0:
            failed += 1
            score *= 0.5
            reasons.append("rate=FLOOD")

        # Dynamic rate-of-change Sigmoid trust fusion (Huang et al., Eq. 4-6)
        t_realtime = checks.get("consistency", 1.0)
        if failed > 0:
            t_realtime = min(t_realtime, score)

        t_prev = self.node_trust[node_id]
        delta_t = abs(t_realtime - t_prev)

        # Sigmoid sensitivity weighting (Eq. 5)
        # Large delta_T (attack onset) -> alpha_1 -> 1.0 (fast response)
        # Small delta_T (stable operation) -> alpha_1 -> ~0.05 (noise filtering)
        exponent = -TDSC_LAMBDA * (delta_t - TDSC_MU)
        exponent = max(-50.0, min(50.0, exponent))
        alpha_1 = 1.0 / (1.0 + math.exp(exponent))
        alpha_2 = 1.0 - alpha_1

        # Historical exponential time decay (Eq. 6)
        hist = list(self.node_trust_history[node_id])
        if hist:
            weights = [math.exp(-TDSC_DECAY_RHO * (k + 1)) for k in range(len(hist))]
            total_w = sum(weights)
            t_history = sum(w * h for w, h in zip(weights, hist)) / total_w
        else:
            t_history = t_prev

        # Comprehensive trust fusion (Eq. 4)
        t_fused = alpha_1 * t_realtime + alpha_2 * t_history
        t_fused = max(0.0, min(1.0, t_fused))

        self.node_trust[node_id] = t_fused
        self.node_trust_history[node_id].appendleft(t_fused)

        # Verdict logic combining consensus failure count and dynamic continuous trust
        if failed >= 2 or t_fused < REVOKE_TRUST_THRESHOLD:
            verdict = "REVOKE"
            if t_fused < REVOKE_TRUST_THRESHOLD:
                reasons.append(f"trust_decay={t_fused:.2f}<{REVOKE_TRUST_THRESHOLD}")
        elif failed == 1 or t_fused < FLAG_TRUST_THRESHOLD or score < ALLOW_SCORE_MIN:
            verdict = "FLAG"
            if t_fused < FLAG_TRUST_THRESHOLD:
                reasons.append(f"trust_drift={t_fused:.2f}<{FLAG_TRUST_THRESHOLD}")
        else:
            verdict = "ALLOW"

        final_score = round(min(score, t_fused), 4)
        return final_score, verdict, reasons


# ---------------------------------------------------------------------------
# Policy Administrator + Compiler + PEP
# ---------------------------------------------------------------------------

class PolicyAdministrator:
    """Translates PE verdict into enforcement intent (Fig.2's PA)."""

    def build_intent(self, node_id: str, verdict: str, reasons: list[str]) -> dict:
        action_map = {
            "ALLOW": "allow_flow",
            "FLAG": "quarantine_flow",   # keep flowing but mark for review / LLM escalation
            "REVOKE": "revoke_flow",
        }
        return {
            "node_id": node_id,
            "action": action_map[verdict],
            "verdict": verdict,
            "reasons": reasons,
        }


def compile_for_pep(intent: dict) -> dict:
    """Compiler: renders PA intent into PEP-consumable instruction (Fig.2 step 3)."""
    return {
        "node_id": intent["node_id"],
        "instruction": intent["action"].upper(),
        "verdict": intent["verdict"],
        "reasons": intent["reasons"],
    }


class PEPAgent:
    """One per sensor/ECU node. Enforces the compiled instruction and holds
    the node's current flow state, so a REVOKE persists until re-allowed
    (Fig.3's continuous-context-check + revoke behavior)."""

    def __init__(self, node_id: str):
        self.node_id = node_id
        self.flow_state = "ACTIVE"
        self.quarantine_streak = 0
        self.recovery_streak = 0

    def enforce(self, instruction: dict) -> dict:
        prev_state = self.flow_state
        if instruction["instruction"] == "REVOKE_FLOW":
            self.flow_state = "REVOKED"
            self.recovery_streak = 0
        elif instruction["instruction"] == "QUARANTINE_FLOW":
            if self.flow_state != "REVOKED":
                self.flow_state = "QUARANTINED"
            self.quarantine_streak += 1
            self.recovery_streak = 0
        else:  # ALLOW_FLOW
            if self.flow_state == "REVOKED":
                self.recovery_streak += 1
                # After 25 consecutive clean ALLOW frames (~1-2s of verified telemetry), re-admit node
                if self.recovery_streak >= 25:
                    self.flow_state = "ACTIVE"
                    self.recovery_streak = 0
                    self.quarantine_streak = 0
            else:
                self.flow_state = "ACTIVE"
                self.quarantine_streak = 0
        return {
            "node_id": self.node_id,
            "prev_state": prev_state,
            "new_state": self.flow_state,
            "state_changed": prev_state != self.flow_state,
        }


# ---------------------------------------------------------------------------
# Zero Trust Controller: wires CM -> PE -> PA -> Compiler -> PEP per frame
# ---------------------------------------------------------------------------

class ZeroTrustController:
    def __init__(self):
        self.cm = ContextManager()
        self.pe = PolicyEngine()
        self.pa = PolicyAdministrator()
        self.peps: dict[str, PEPAgent] = {}

    def _get_pep(self, node_id: str) -> PEPAgent:
        if node_id not in self.peps:
            self.peps[node_id] = PEPAgent(node_id)
        return self.peps[node_id]

    def process_frame(self, frame: dict) -> dict:
        t0 = time.perf_counter()

        checks = self.cm.update_and_check(frame)
        flood_ok = self.cm.flood_check(frame["node_id"], frame["ts"])
        score, verdict, reasons = self.pe.evaluate(frame["node_id"], checks, flood_ok)
        intent = self.pa.build_intent(frame["node_id"], verdict, reasons)
        instruction = compile_for_pep(intent)
        pep = self._get_pep(frame["node_id"])
        enforcement = pep.enforce(instruction)
        self.cm.commit(frame["node_id"], frame["ts"], frame["value"], verdict)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        gt_val = frame.get("gt_value", frame["value"])
        return {
            "ts": frame["ts"],
            "node_id": frame["node_id"],
            "signal": frame.get("signal", ""),
            "unit": frame.get("unit", ""),
            "value": frame["value"],
            "gt_value": gt_val,
            "discrepancy": round(abs(frame["value"] - gt_val), 5),
            "trust_score": score,
            "verdict": verdict,
            "reasons": reasons,
            "checks": checks,
            "pep_state": enforcement["new_state"],
            "state_changed": enforcement["state_changed"],
            "latency_ms": round(latency_ms, 5),
            "ground_truth_attack": frame.get("attack", "none"),  # eval-only, not used above
        }


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run(trace_path: str, out_path: str):
    controller = ZeroTrustController()
    decisions = []

    with open(trace_path) as f:
        for line in f:
            frame = json.loads(line)
            decisions.append(controller.process_frame(frame))

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w") as f:
        for d in decisions:
            f.write(json.dumps(d) + "\n")

    return decisions


def summarize(decisions: list[dict]):
    total = len(decisions)
    latencies = [d["latency_ms"] for d in decisions]
    avg_latency = mean(latencies) if latencies else 0.0

    # ground-truth attack frames vs verdict
    gt_attack = [d for d in decisions if d["ground_truth_attack"] != "none"]
    gt_clean = [d for d in decisions if d["ground_truth_attack"] == "none"]

    caught = sum(1 for d in gt_attack if d["verdict"] in ("REVOKE", "FLAG"))
    missed = len(gt_attack) - caught
    false_positives = sum(1 for d in gt_clean if d["verdict"] in ("REVOKE", "FLAG"))

    by_attack_type = defaultdict(lambda: {"total": 0, "caught": 0})
    for d in gt_attack:
        atk = d["ground_truth_attack"]
        by_attack_type[atk]["total"] += 1
        if d["verdict"] in ("REVOKE", "FLAG"):
            by_attack_type[atk]["caught"] += 1

    print(f"\n=== ZTA Controller Evaluation ===")
    print(f"Total frames processed:      {total}")
    print(f"Avg PE decision latency:     {avg_latency:.5f} ms  (paper baseline: 0.155 ms)")
    print(f"Ground-truth attack frames:  {len(gt_attack)}")
    print(f"  Caught (FLAG or REVOKE):   {caught}  ({100*caught/max(1,len(gt_attack)):.1f}%)")
    print(f"  Missed (ALLOW):            {missed}")
    print(f"Clean frames:                {len(gt_clean)}")
    print(f"  False positives:           {false_positives}  ({100*false_positives/max(1,len(gt_clean)):.3f}%)")
    print(f"\nPer-attack-type detection rate:")
    for atk, stats in sorted(by_attack_type.items()):
        rate = 100 * stats["caught"] / max(1, stats["total"])
        print(f"  {atk:10s}: {stats['caught']:4d}/{stats['total']:4d}  ({rate:.1f}%)")

    revoked_nodes = {d["node_id"] for d in decisions if d["verdict"] == "REVOKE"}
    print(f"\nNodes that hit REVOKE at least once: {sorted(revoked_nodes)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    proj_root = Path(__file__).resolve().parent.parent
    ap.add_argument("--trace", type=str, default=str(proj_root / "logs" / "can_trace.jsonl"))
    ap.add_argument("--out", type=str, default=str(proj_root / "logs" / "decisions.jsonl"))
    args = ap.parse_args()

    decisions = run(args.trace, args.out)
    summarize(decisions)
    print(f"\nFull decision log -> {args.out}")
