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
import time
import dataclasses
from dataclasses import dataclass, field
from collections import defaultdict, deque
from statistics import mean, pstdev
from pathlib import Path

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from controller.policy import (POLICY_TABLE, CONSISTENCY_GROUPS, CHECK_WEIGHTS,
                                FAIL_THRESHOLD, ALLOW_SCORE_MIN)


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


class ContextManager:
    """Maintains rolling state per node and runs the raw verification checks."""

    def __init__(self):
        self.state: dict[str, NodeState] = defaultdict(NodeState)
        self.latest_by_group_member: dict[str, tuple[float, float]] = {}  # node -> (ts, value)

    def update_and_check(self, frame: dict) -> dict:
        node_id = frame["node_id"]
        ts, value = frame["ts"], frame["value"]
        policy = POLICY_TABLE.get(node_id)
        st = self.state[node_id]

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
        # Real sensors carry continuous noise; an exact repeat of a
        # previously-seen value (beyond quantization noise) after the
        # signal has since moved on is a replay signature. Exception:
        # values sitting exactly at a sensor's physical bound (e.g. brake
        # pressure resting at 0 whenever the driver isn't braking) recur
        # legitimately and often -- that's saturation, not replay.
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
        # Uses ONLY the trusted (previously-ALLOWed) history, so an ongoing
        # attack can't pollute the baseline it's being measured against.
        if len(st.trusted_history) >= 10:
            vals = [v for _, v in st.trusted_history]
            span = (policy.bounds[1] - policy.bounds[0]) if policy else 10.0
            sigma_floor = max(0.40, span * 0.02)
            mu, sigma = mean(vals), max(sigma_floor, pstdev(vals))
            z = abs(value - mu) / sigma
            checks["statistical"] = 1.0 if z <= 6.0 else max(0.0, 1.0 - (z - 6.0) / 10.0)
        else:
            checks["statistical"] = 1.0

        # 5. Cross-sensor consistency ------------------------------------------
        self.latest_by_group_member[node_id] = (ts, value)
        checks["consistency"] = self._group_consistency(node_id, ts, value)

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
        (ALLOW) get folded into the statistical baseline -- this is what
        keeps a slow-drift or in-progress spoof from corrupting its own
        detection baseline over time."""
        if verdict == "ALLOW":
            self.state[node_id].trusted_history.append((ts, value))

    def _group_consistency(self, node_id: str, ts: float, value: float) -> float:
        for grp in CONSISTENCY_GROUPS:
            if node_id not in grp["members"]:
                continue
            peers = []
            for m in grp["members"]:
                if m == node_id:
                    continue
                entry = self.latest_by_group_member.get(m)
                if entry and abs(entry[0] - ts) < 1.0:  # peer reading within 1s window
                    peers.append(entry[1])
            if not peers:
                return 1.0  # no peer data yet, can't judge
            group_vals = peers + [value]
            med = sorted(group_vals)[len(group_vals) // 2]
            dev = abs(value - med)
            return 1.0 if dev <= grp["tolerance"] else max(0.0, 1.0 - (dev - grp["tolerance"]) / (grp["tolerance"] * 3))
        return 1.0  # not part of any group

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

    Verdict uses a failure-count consensus rule rather than a pure linear
    blend: a single strong signal (e.g. replay, or a physically-impossible
    rate of change) should not be diluted away by four passing checks, the
    way a weighted-average score would let happen. The weighted score is
    still computed and logged -- it's useful severity context for the
    (future) LLM layer -- but it does not solely decide ALLOW/FLAG/REVOKE.
    """

    def evaluate(self, checks: dict, flood_ok: float) -> tuple[float, str, list[str]]:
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

        if failed >= 2:
            verdict = "REVOKE"
        elif failed == 1:
            verdict = "FLAG"
        elif score < ALLOW_SCORE_MIN:
            verdict = "FLAG"   # no hard check failed, but baseline is drifting
        else:
            verdict = "ALLOW"
        return round(score, 4), verdict, reasons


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
        score, verdict, reasons = self.pe.evaluate(checks, flood_ok)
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
