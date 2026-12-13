"""Audit-grade ProofCertificate compiler, counterfactual sensitivity engine, and zero-LLM verifier."""

from open_gaap_rules.proofs.compiler import (
    PROOF_SCHEMA_VERSION,
    canonical_sha256,
    compile_proof,
    precompute_decimal_steps,
)
from open_gaap_rules.proofs.verifier import ProofVerificationResult, verify_proof

__all__ = [
    "PROOF_SCHEMA_VERSION",
    "ProofVerificationResult",
    "canonical_sha256",
    "compile_proof",
    "precompute_decimal_steps",
    "verify_proof",
]
