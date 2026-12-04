"""
Control Plane: Policy Decision Point (PDP) (NIST SP 800-207)
===========================================================
Houses:
  1. Policy Engine (PE): Aggregates trust signals, threat indicators, and identity attestation.
     Makes authoritative security verdicts: ALLOW, RESTRICT, QUARANTINE, BLOCK.
  2. Policy Administrator (PA): Translates PE verdicts into enforcement instructions,
     issues short-lived capability tokens, and controls PEP execution.
"""

from __future__ import annotations
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any

from control_plane.agents.trust_evaluation_agent import TrustAssessment
from control_plane.agents.threat_detection_agent import ThreatReport
from control_plane.agents.identity_credential_agent import IdentityAttestationResult


class Verdict:
    ALLOW = "ALLOW"             # Full trust: wire data forwarded to actuators
    RESTRICT = "RESTRICT"       # Moderate uncertainty: rate-limited or clamped
    QUARANTINE = "QUARANTINE"   # Suspicious: signal isolated, fallback engaged
    BLOCK = "BLOCK"             # Active attack / Revoked: node quarantined permanently


@dataclass
class EnforcementInstruction:
    token_id: str
    target_sensor: str
    verdict: str
    action: str                 # "FORWARD" | "CLAMP_RATE" | "ACTIVATE_VIRTUAL_SYNTHESIS" | "DROP"
    trust_score: float
    reason: str
    issued_timestamp: float
    valid_duration_ms: float = 100.0


class PolicyEngine:
    """
    NIST SP 800-207 Policy Engine (PE).
    Authoritative decision-maker evaluating multi-source security intelligence.
    """

    def __init__(self,
                 allow_threshold: float = 0.85,
                 restrict_threshold: float = 0.50,
                 quarantine_threshold: float = 0.20):
        self.allow_threshold = allow_threshold
        self.restrict_threshold = restrict_threshold
        self.quarantine_threshold = quarantine_threshold

    def evaluate_verdict(self,
                         sensor_id: str,
                         threat: ThreatReport,
                         trust: TrustAssessment,
                         identity: Optional[IdentityAttestationResult] = None) -> Tuple[str, str]:
        """
        Synthesizes signals into a unified policy verdict.
        """
        # 1. Identity Failure -> Immediate BLOCK
        if identity is not None and not identity.is_authenticated:
            return Verdict.BLOCK, f"IDENTITY_FAILURE: {identity.failure_reason}"

        # 2. Critical Threat Contradiction -> BLOCK
        if threat.threat_severity == "CRITICAL":
            return Verdict.BLOCK, f"CRITICAL_PHYSICAL_BREACH: {', '.join(threat.failed_checks)}"

        # 3. Trust Score Degradation
        if trust.trust_score < self.quarantine_threshold:
            return Verdict.BLOCK, f"NODE_TRUST_REVOKED (T = {trust.trust_score:.2f} < {self.quarantine_threshold})"

        if trust.trust_score < self.restrict_threshold or threat.is_anomaly:
            return Verdict.QUARANTINE, f"ANOMALOUS_TELEMETRY: {', '.join(threat.failed_checks)}"

        if trust.trust_score < self.allow_threshold:
            return Verdict.RESTRICT, f"ELEVATED_RISK_MONITORING (T = {trust.trust_score:.2f})"

        return Verdict.ALLOW, "AUTHENTICATED_AND_VERIFIED"


class PolicyAdministrator:
    """
    NIST SP 800-207 Policy Administrator (PA).
    Translates PE decisions into enforcement instructions and capability tokens for PEPs.
    """

    def __init__(self, policy_engine: PolicyEngine):
        self.pe = policy_engine
        self.active_tokens: Dict[str, EnforcementInstruction] = {}

    def issue_enforcement_instruction(self,
                                      sensor_id: str,
                                      threat: ThreatReport,
                                      trust: TrustAssessment,
                                      identity: Optional[IdentityAttestationResult] = None) -> EnforcementInstruction:
        verdict, reason = self.pe.evaluate_verdict(sensor_id, threat, trust, identity)

        if verdict == Verdict.ALLOW:
            action = "FORWARD"
        elif verdict == Verdict.RESTRICT:
            action = "CLAMP_RATE"
        elif verdict == Verdict.QUARANTINE or verdict == Verdict.BLOCK:
            action = "ACTIVATE_VIRTUAL_SYNTHESIS"
        else:
            action = "DROP"

        token = EnforcementInstruction(
            token_id=f"TKN-{uuid.uuid4().hex[:8].upper()}",
            target_sensor=sensor_id,
            verdict=verdict,
            action=action,
            trust_score=trust.trust_score,
            reason=reason,
            issued_timestamp=time.time(),
            valid_duration_ms=100.0
        )

        self.active_tokens[sensor_id] = token
        return token
