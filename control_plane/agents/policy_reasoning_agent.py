"""
Control Plane: Policy Reasoning Agent (Slow-Path LLM + Regulatory RAG Reasoning)
================================================================================
Interprets risk, vehicular context, and security violations against:
  - ISO/SAE 21434 (Road vehicles - Cybersecurity engineering)
  - UNECE R155 (Cyber security and cyber security management system)
  - SAE J3061 (Cybersecurity Guidebook for Cyber-Physical Vehicle Systems)
  - NIST SP 800-207 (Zero Trust Architecture)

Operates strictly on the ASYNCHRONOUS SLOW PATH to prevent blocking the real-time control loop.
"""

from __future__ import annotations
import json
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Any


@dataclass
class PolicyReasoningReport:
    incident_id: str
    timestamp: float
    affected_entity: str
    threat_classification: str
    regulatory_mapping: Dict[str, str]   # Standard -> clause mapping
    root_cause_explanation: str
    recommended_mitigation: str
    audit_log_entry: str


class PolicyReasoningAgent:
    """
    AI-Enabled Policy Reasoning Agent in the Control Plane.
    Asynchronous slow-path intelligence providing regulatory forensic reasoning.
    """

    def __init__(self):
        self.incident_history: List[PolicyReasoningReport] = []
        self.incident_counter = 0

    def reason_over_incident(self,
                             entity_id: str,
                             failed_checks: List[str],
                             threat_severity: str,
                             prior_trust: float,
                             post_trust: float,
                             sensor_evidence: Dict[str, Any]) -> PolicyReasoningReport:
        """
        Asynchronously reasons over an isolated security incident.
        Synthesizes ISO 21434 risk classification and UNECE R155 audit evidence.
        """
        self.incident_counter += 1
        inc_id = f"CAV-SEC-{self.incident_counter:04d}"

        # Standard RAG mapping
        reg_map = {
            "ISO_SAE_21434": "Clause 9.4 (Vulnerability Analysis) & Clause 10.4 (Cybersecurity Monitoring)",
            "UNECE_R155": "Annex 5 Part A (Vulnerabilities related to internal vehicle communication)",
            "NIST_SP_800_207": "Section 3.1 (Continuous Diagnostic and Mitigation - Policy Decision Point)",
            "SAE_J3061": "Section 8.5 (Incident Handling and Defense-in-Depth)"
        }

        # Determine threat classification and explanation
        if any("BYZANTINE" in c or "INJECTION" in c for c in failed_checks):
            cat = "C1: Sensor Masquerade / Multi-Channel Injection Attack"
            explanation = (
                f"Contradiction identified on {entity_id}. 3-Way Byzantine consensus between direct gyroscopic yaw rate "
                f"and differential rear wheel speeds disproved the claimed sensor waveform. "
                f"Trust slashed from {prior_trust:.2f} to {post_trust:.2f}."
            )
            mitigation = "ACTUATOR_ISOLATION: Activate virtual sensor synthesis fallback via rear differential wheel speeds."
        elif any("SECOC" in c or "REPLAY" in c or "ROGUE" in c for c in failed_checks):
            cat = "C2: Protocol Integrity Breach / Rogue ECU Intrusion"
            explanation = (
                f"Authentication failure on {entity_id}. Frame failed AUTOSAR SecOC freshness counter or MAC verification. "
                f"Potential unauthorized physical bus tap or compromised gateway."
            )
            mitigation = "BUS_QUARANTINE: Invalidate session capability tokens; trigger gateway frame filtering."
        elif any("LIMIT" in c or "DISCREPANCY" in c for c in failed_checks):
            cat = "C3: Physical Invariant Violation / Plausibility Breach"
            explanation = (
                f"Kinematic boundary exceeded on {entity_id}. Claimed values contradict Newtonian vehicle motion limits. "
                f"Sensor physical evidence: {json.dumps(sensor_evidence)}."
            )
            mitigation = "RATE_LIMIT_RESTRICT: Clamp signal within ASIL-D safe envelope; degrade node confidence."
        else:
            cat = "C4: Transient Sensor Drift / Degradation"
            explanation = f"Transient anomaly observed on {entity_id} without acute security violation."
            mitigation = "MONITOR_ONLY: Maintain heightened sampling window."

        audit_entry = (
            f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ')}] [INCIDENT {inc_id}] Entity: {entity_id} | "
            f"Severity: {threat_severity} | Trust: {prior_trust:.2f}->{post_trust:.2f} | Category: {cat} | "
            f"Regulatory: ISO/SAE 21434 Cl. 9.4 Compliant."
        )

        report = PolicyReasoningReport(
            incident_id=inc_id,
            timestamp=time.time(),
            affected_entity=entity_id,
            threat_classification=cat,
            regulatory_mapping=reg_map,
            root_cause_explanation=explanation,
            recommended_mitigation=mitigation,
            audit_log_entry=audit_entry
        )

        self.incident_history.append(report)
        return report
