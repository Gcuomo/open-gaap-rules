"""Independent zero-LLM verifier for open-gaap-rules ProofCertificates."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Mapping

from jsonschema import Draft202012Validator, ValidationError

from open_gaap_rules.calculators.asc842_math import populate_asc842_computed_fields
from open_gaap_rules.opa_runner import OPARunner
from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.proofs.compiler import (
    PER_ITEM_JUDGMENT_GATES,
    _effective_policy_dict,
    canonical_sha256,
    precompute_decimal_steps,
)


@dataclass(frozen=True)
class ProofVerificationResult:
    """Structured result emitted by ``verify_proof``."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    checks_passed: list[str] = field(default_factory=list)


def _reconstruct_resolved_judgments(derivation_dag: list[Mapping[str, Any]]) -> dict[str, Any]:
    reconstructed: dict[str, Any] = {}
    for step in derivation_dag:
        if step.get("step_kind") != "JUDGMENT_PREMISE":
            continue
        gate = str(step.get("gate", ""))
        item_id = step.get("item_id")
        slot = {
            "verdict": step.get("chosen_premise"),
            "memo_id": step.get("memo_id") or "PROOF-REPLAY-MEMO",
            "verified_gates_passed": bool(step.get("verified_gates_passed", False)),
        }
        if item_id is not None or gate in PER_ITEM_JUDGMENT_GATES:
            reconstructed.setdefault(gate, {})[str(item_id)] = slot
        else:
            reconstructed[gate] = slot
    return reconstructed


def verify_proof(
    proof_cert: Mapping[str, Any],
    raw_facts: Mapping[str, Any],
    policy: Mapping[str, Any] | None = None,
    gate_certs: Mapping[str, Mapping[str, Any]] | None = None,
    opa_runner: OPARunner | None = None,
    *,
    topic: str = "asc606",
    shared_context: Mapping[str, Any] | None = None,
) -> ProofVerificationResult:
    """Independently verify a ProofCertificate (ASC 606 or ASC 842) with zero LLM calls."""
    topic_norm = topic.strip().lower()
    if topic_norm not in {"asc606", "asc842"}:
        raise ValueError(f"Unsupported proof topic '{topic}'. Expected 'asc606' or 'asc842'.")

    paths = get_engine_paths()
    errors: list[str] = []
    checks_passed: list[str] = []

    # 1. Schema conformance
    cert_schema = json.loads(paths.proof_certificate_schema.read_text(encoding="utf-8"))
    try:
        Draft202012Validator(cert_schema).validate(dict(proof_cert))
        checks_passed.append("SCHEMA_CONFORMANCE")
    except ValidationError as exc:
        errors.append(f"SCHEMA_CONFORMANCE: {exc.message}")
        return ProofVerificationResult(valid=False, errors=errors, checks_passed=checks_passed)

    # 2. Cryptographic digest integrity (tamper detection)
    provenance = proof_cert["provenance"]
    effective_policy = _effective_policy_dict(policy)
    expected_policy_sha = canonical_sha256(effective_policy)
    if provenance["policy_sha256"] != expected_policy_sha:
        errors.append("TAMPER_DETECTED: policy_sha256 does not match supplied policy.")

    facts_copy = copy.deepcopy(dict(raw_facts))
    if shared_context is not None:
        facts_copy["shared_context"] = copy.deepcopy(dict(shared_context))
    raw_rj = facts_copy.pop("resolved_judgments", {})
    expected_facts_sha = canonical_sha256(facts_copy)
    if provenance["input_facts_sha256"] != expected_facts_sha:
        errors.append("TAMPER_DETECTED: input_facts_sha256 does not match supplied raw_facts.")

    reconstructed_rj = _reconstruct_resolved_judgments(proof_cert["derivation_dag"])
    rj_for_replay = reconstructed_rj if reconstructed_rj else (raw_rj or {})
    # Recompute certificate self-seal digest
    cert_unsealed = copy.deepcopy(dict(proof_cert))
    cert_unsealed["provenance"]["certificate_sha256"] = ""
    expected_cert_sha = canonical_sha256(cert_unsealed)
    if provenance["certificate_sha256"] != expected_cert_sha:
        errors.append("TAMPER_DETECTED: certificate_sha256 does not match certificate body.")

    if not errors:
        checks_passed.append("CRYPTOGRAPHIC_PROVENANCE")

    # 3. Closed-world active-node completeness verification
    ledger = proof_cert["completeness_ledger"]
    index_path = paths.asc842_node_index_path if topic_norm == "asc842" else paths.node_index_path
    node_index = json.loads(index_path.read_text(encoding="utf-8"))
    expected_active_total = len(
        [n for n in node_index["nodes"] if n["status"] == "ACTIVE"]
    ) + len([l for l in node_index["leaves"] if l["status"] == "ACTIVE"])

    s_det = set(ledger["evaluated_deterministic_ids"])
    s_judg = set(ledger["evaluated_judgment_ids"])
    s_prune = set(ledger["explicitly_pruned_ids"])
    s_unres = set(ledger["unresolved_blocking_ids"])
    s_unacc = set(ledger["unaccounted_node_ids"])

    completeness_ok = True
    if ledger["total_active_nodes"] != expected_active_total:
        errors.append(
            f"COMPLETENESS_MISMATCH: total_active_nodes={ledger['total_active_nodes']} != {expected_active_total}."
        )
        completeness_ok = False
    if ledger["unaccounted_nodes"] != 0 or len(s_unacc) != 0:
        errors.append(f"COMPLETENESS_MISMATCH: unaccounted_nodes={ledger['unaccounted_nodes']}.")
        completeness_ok = False
    if (len(s_det) + len(s_judg) + len(s_prune) + len(s_unres)) != len(
        s_det | s_judg | s_prune | s_unres
    ):
        errors.append("COMPLETENESS_MISMATCH: overlapping node IDs across completeness ledger sets.")
        completeness_ok = False
    if len(s_det | s_judg | s_prune | s_unres) != expected_active_total:
        errors.append("COMPLETENESS_MISMATCH: ledger sets do not sum to total_active_nodes.")
        completeness_ok = False
    if proof_cert["proof_status"] == "PROOF_VALID_COMPLETE" and (
        ledger["unresolved_blocking"] != 0 or len(s_unres) != 0
    ):
        errors.append(
            "COMPLETENESS_MISMATCH: PROOF_VALID_COMPLETE cannot have unresolved_blocking nodes."
        )
        completeness_ok = False
    if completeness_ok:
        checks_passed.append("CLOSED_WORLD_COMPLETENESS")

    # 4. Gate certificate checks for JUDGMENT_PREMISE steps
    gate_checks_ok = True
    for step in proof_cert["derivation_dag"]:
        if step.get("step_kind") != "JUDGMENT_PREMISE":
            continue
        if step.get("verified_gates_passed") is not True:
            errors.append(
                f"GATE_VERIFICATION_FAILED: JUDGMENT_PREMISE {step['node_id']} lacks verified_gates_passed=True."
            )
            gate_checks_ok = False
        if gate_certs is not None:
            gate = str(step.get("gate", ""))
            item_id = step.get("item_id")
            cert_key = f"{gate}:{item_id}" if item_id else gate
            gcert = (
                gate_certs.get(cert_key)
                or gate_certs.get(str(step["node_id"]))
                or gate_certs.get(gate)
            )
            if not isinstance(gcert, Mapping) or gcert.get("verified_gates_passed") is not True:
                errors.append(
                    f"GATE_CERT_REJECTED: supplied gate_certs did not pass G-01..G-07 for {cert_key}."
                )
                gate_checks_ok = False
    if gate_checks_ok:
        checks_passed.append("GATE_CERTIFICATES")

    # 5. Independent zero-LLM replay (Decimal math + OPA)
    runner = opa_runner or OPARunner()
    replay_input = copy.deepcopy(facts_copy)
    replay_input["resolved_judgments"] = rj_for_replay
    if topic_norm == "asc842":
        enriched_replay, _ = populate_asc842_computed_fields(
            replay_input, shared_context=replay_input.get("shared_context")
        )
        replayed_decision = runner.eval_asc842_pipeline(
            enriched_replay, company_policy_override=policy
        )
    else:
        enriched_replay, _ = precompute_decimal_steps(replay_input)
        replayed_decision = runner.eval_pipeline(
            enriched_replay, company_policy_override=policy
        )
    if replayed_decision != proof_cert["conclusion"]:
        errors.append(
            "REPLAY_DIVERGENCE: independent Decimal + OPA replay does not match proof_cert['conclusion']."
        )
    else:
        checks_passed.append("INDEPENDENT_REPLAY")

    return ProofVerificationResult(
        valid=len(errors) == 0,
        errors=errors,
        checks_passed=checks_passed,
    )
