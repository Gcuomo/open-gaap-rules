"""Federated multi-topic GAAP orchestration, handoff guards, and dual-graph proof verification."""

from open_gaap_rules.federation.handoff_guard import (
    HARD_MAX_CALL_DEPTH,
    HandoffValidationResult,
    validate_handoff_envelope,
)
from open_gaap_rules.federation.orchestrator import (
    compile_federated_proof,
    verify_federated_proof,
)

__all__ = [
    "HARD_MAX_CALL_DEPTH",
    "HandoffValidationResult",
    "validate_handoff_envelope",
    "compile_federated_proof",
    "verify_federated_proof",
]
