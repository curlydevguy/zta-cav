"""
Control Plane: Identity & Credential Agent (AUTOSAR SecOC & Hardware Attestation)
=================================================================================
Verifies ECU / sensor identities, checks cryptographic integrity, and enforces
AUTOSAR SecOC (Secure Onboard Communication) freshness counters.
"""

from __future__ import annotations
import hmac
import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Any


@dataclass
class IdentityAttestationResult:
    entity_id: str
    is_authenticated: bool
    freshness_valid: bool
    mac_valid: bool
    sequence_id: int
    failure_reason: Optional[str] = None


class IdentityCredentialAgent:
    """
    AI-Enabled Identity & Credential Agent in the Control Plane.
    Enforces cryptographic validation & freshness for internal CAN / Ethernet frames.
    """

    def __init__(self, secret_key: bytes = b"IIT_ROORKEE_CAV_ZTA_KEY_2026"):
        self.secret_key = secret_key
        # Track freshness sequence counters per ECU
        self.fvm_counters: Dict[str, int] = {}
        # Registered ECUs and their cryptographic capabilities
        self.registered_ecus: Dict[str, Dict[str, Any]] = {
            "ECU_GATEWAY": {"type": "GATEWAY", "can_id": 0x100, "trusted": True},
            "ECU_BRAKE": {"type": "ACTUATOR", "can_id": 0x120, "trusted": True},
            "ECU_STEER": {"type": "ACTUATOR", "can_id": 0x140, "trusted": True},
            "ECU_POWERTRAIN": {"type": "ACTUATOR", "can_id": 0x160, "trusted": True},
            "ECU_IMU": {"type": "SENSOR", "can_id": 0x200, "trusted": True},
            "ECU_RADAR": {"type": "SENSOR", "can_id": 0x220, "trusted": True},
            "ECU_CAMERA": {"type": "SENSOR", "can_id": 0x240, "trusted": True},
            "ECU_WHEEL_FL": {"type": "SENSOR", "can_id": 0x301, "trusted": True},
            "ECU_WHEEL_FR": {"type": "SENSOR", "can_id": 0x302, "trusted": True},
            "ECU_WHEEL_RL": {"type": "SENSOR", "can_id": 0x303, "trusted": True},
            "ECU_WHEEL_RR": {"type": "SENSOR", "can_id": 0x304, "trusted": True},
            # Internal CAN message sensor streams
            "STEER_ANGLE": {"type": "SENSOR_STREAM", "ecu": "ECU_STEER", "can_id": 0x140, "trusted": True},
            "IMU_YAW_RATE": {"type": "SENSOR_STREAM", "ecu": "ECU_IMU", "can_id": 0x200, "trusted": True},
            "IMU_ACCEL_X": {"type": "SENSOR_STREAM", "ecu": "ECU_IMU", "can_id": 0x200, "trusted": True},
            "SPEED_VEH": {"type": "SENSOR_STREAM", "ecu": "ECU_POWERTRAIN", "can_id": 0x160, "trusted": True},
            "WHEEL_SPD_FL": {"type": "SENSOR_STREAM", "ecu": "ECU_WHEEL_FL", "can_id": 0x301, "trusted": True},
            "WHEEL_SPD_FR": {"type": "SENSOR_STREAM", "ecu": "ECU_WHEEL_FR", "can_id": 0x302, "trusted": True},
            "WHEEL_SPD_RL": {"type": "SENSOR_STREAM", "ecu": "ECU_WHEEL_RL", "can_id": 0x303, "trusted": True},
            "WHEEL_SPD_RR": {"type": "SENSOR_STREAM", "ecu": "ECU_WHEEL_RR", "can_id": 0x304, "trusted": True},
        }

    def generate_secoc_mac(self, entity_id: str, seq: int, payload_bytes: bytes) -> str:
        """Generates AUTOSAR SecOC truncated CMAC (AES-128 / HMAC-SHA256 64-bit truncation)."""
        data = entity_id.encode() + seq.to_bytes(4, 'big') + payload_bytes
        h = hmac.new(self.secret_key, data, hashlib.sha256).hexdigest()
        return h[:16]  # Truncated 8-byte (64-bit) MAC for CAN-FD efficiency

    def verify_entity_message(self, entity_id: str,
                              seq: int,
                              payload_bytes: bytes,
                              claimed_mac: Optional[str] = None) -> IdentityAttestationResult:
        """
        Verifies ECU registration, sequence freshness (replay defense), and MAC signature.
        """
        # 1. Device Registration Check
        if entity_id not in self.registered_ecus:
            return IdentityAttestationResult(
                entity_id=entity_id,
                is_authenticated=False,
                freshness_valid=False,
                mac_valid=False,
                sequence_id=seq,
                failure_reason="UNREGISTERED_ROGUE_ECU"
            )

        # 2. Freshness Counter Check (AUTOSAR Freshness Value Manager)
        last_seq = self.fvm_counters.get(entity_id, -1)
        if seq <= last_seq:
            return IdentityAttestationResult(
                entity_id=entity_id,
                is_authenticated=False,
                freshness_valid=False,
                mac_valid=True,
                sequence_id=seq,
                failure_reason=f"STALE_OR_REPLAYED_SEQUENCE (seq {seq} <= last {last_seq})"
            )

        # 3. MAC Cryptographic Verification
        if claimed_mac is not None:
            expected_mac = self.generate_secoc_mac(entity_id, seq, payload_bytes)
            if not hmac.compare_digest(expected_mac, claimed_mac):
                return IdentityAttestationResult(
                    entity_id=entity_id,
                    is_authenticated=False,
                    freshness_valid=True,
                    mac_valid=False,
                    sequence_id=seq,
                    failure_reason="INVALID_SECOC_MAC_SIGNATURE"
                )

        # Update counter on successful verification
        self.fvm_counters[entity_id] = seq

        return IdentityAttestationResult(
            entity_id=entity_id,
            is_authenticated=True,
            freshness_valid=True,
            mac_valid=True,
            sequence_id=seq,
            failure_reason=None
        )
