"""Federated multi-topic handoff validation and cycle/depth guards."""

from open_gaap_rules.federation.handoff_guard import (
    HARD_MAX_CALL_DEPTH,
    HandoffValidationResult,
    validate_handoff_envelope,
)

__all__ = [
    "HARD_MAX_CALL_DEPTH",
    "HandoffValidationResult",
    "validate_handoff_envelope",
]
