"""
Control Plane: Trust Evaluation Agent (IEEE TDSC 2026 Sigmoid Dynamic Trust Engine)
==================================================================================
Assesses subjective reputation of internal vehicular ECUs and data sources.
Implements:
  - Multi-Dimensional Cosine Similarity Direct Trust mapping via Tanh (Eq. 2-3).
  - Rate-of-Change Sigmoid Trust Fusion (alpha_1, alpha_2) (Eq. 4-5).
  - Exponential Historical Time-Decay Memory (T_history) (Eq. 6).
  - Asymmetric penalty slashing and gradual rehabilitation.
"""

from __future__ import annotations
import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class TrustAssessment:
    entity_id: str
    trust_score: float             # Current subjective trust T in [0, 1]
    direct_trust: float            # Real-time direct trust T_direct
    history_trust: float           # Exponentially weighted historical trust
    delta_t: float                 # Rate of change |T_direct - T_prev|
    alpha_1: float                 # Real-time weight
    alpha_2: float                 # Historical weight
    reputation_tier: str           # "TRUSTED" | "MONITORED" | "QUARANTINED" | "REVOKED"
    penalty_applied: float = 0.0


class TrustEvaluationAgent:
    """
    AI-Enabled Trust Evaluation Agent in the Control Plane.
    Continuous assessment of internal ECU/sensor trust with microsecond execution.
    """

    def __init__(self,
                 beta: float = 4.0,
                 theta_0: float = 0.50,
                 lambda_sig: float = 12.0,
                 mu_sig: float = 0.25,
                 rho: float = 0.15,
                 history_len: int = 20):
        self.beta = beta
        self.theta_0 = theta_0
        self.lambda_sig = lambda_sig
        self.mu_sig = mu_sig
        self.rho = rho
        self.history_len = history_len

        self.trust_scores: Dict[str, float] = {}
        self.trust_history: Dict[str, List[float]] = {}
        self.penalties_log: Dict[str, List[float]] = {}

    def get_trust(self, entity_id: str) -> float:
        if entity_id not in self.trust_scores:
            self.trust_scores[entity_id] = 1.0
            self.trust_history[entity_id] = [1.0]
        return self.trust_scores[entity_id]

    def evaluate_direct_trust(self, mean_ci: float) -> float:
        """
        Maps mean consistency index to direct trust via hyperbolic tangent (Eq. 3):
        T_direct = (1 + tanh(beta * (CI_mean - theta_0))) / 2
        """
        val = math.tanh(self.beta * (mean_ci - self.theta_0))
        return round((1.0 + val) / 2.0, 4)

    def update_trust(self, entity_id: str,
                     direct_trust: Optional[float] = None,
                     penalty_delta: Optional[float] = None) -> TrustAssessment:
        """
        Computes composite trust update using IEEE TDSC 2026 Sigmoid weighting.
        """
        t_prev = self.get_trust(entity_id)

        if penalty_delta is not None:
            t_instant = max(0.0, min(1.0, t_prev + penalty_delta))
            t_direct = t_instant
        elif direct_trust is not None:
            t_direct = max(0.0, min(1.0, direct_trust))
            t_instant = t_direct
        else:
            t_direct = t_prev
            t_instant = min(1.0, t_prev + 0.015)  # Steady clean rehabilitation

        # Rate of change
        delta_t = abs(t_instant - t_prev)

        # Dynamic Sigmoid weight modulation
        alpha_1 = 1.0 / (1.0 + math.exp(-self.lambda_sig * (delta_t - self.mu_sig)))
        alpha_2 = 1.0 - alpha_1

        # Exponential time decay history
        hist = self.trust_history.get(entity_id, [1.0])
        weights = [math.exp(-self.rho * k) for k in range(len(hist))]
        w_sum = sum(weights)
        t_hist = sum(w * t_val for w, t_val in zip(weights, hist)) / w_sum

        # Composite dynamic trust
        t_composite = round(alpha_1 * t_instant + alpha_2 * t_hist, 4)
        t_composite = max(0.0, min(1.0, t_composite))

        # Update tracking
        self.trust_scores[entity_id] = t_composite
        hist.insert(0, t_composite)
        if len(hist) > self.history_len:
            hist.pop()

        # Categorize reputation tier
        if t_composite >= 0.85:
            tier = "TRUSTED"
        elif t_composite >= 0.50:
            tier = "MONITORED"
        elif t_composite >= 0.20:
            tier = "QUARANTINED"
        else:
            tier = "REVOKED"

        return TrustAssessment(
            entity_id=entity_id,
            trust_score=t_composite,
            direct_trust=t_direct,
            history_trust=round(t_hist, 4),
            delta_t=round(delta_t, 4),
            alpha_1=round(alpha_1, 4),
            alpha_2=round(alpha_2, 4),
            reputation_tier=tier,
            penalty_applied=round(penalty_delta if penalty_delta is not None else 0.0, 4)
        )
