"""Federated Multi-Topic GAAP Orchestrator & Zero-LLM Dual-Graph Proof Verifier.

Routes cross-topic calls strictly through typed ``HandoffEnvelope`` records
validated by ``handoff_guard.validate_handoff_envelope`` (enforcing cycle
detection and ``max_call_depth = 3``) and authorized by ``usgaap.meta.precedence``.
Executes bounded public ports on callee topics (e.g., ASC 606 Step 4 SSP allocation,
ASC 606 15-42B combined predominant revenue, and ASC 606 Step 1/5 sale-leaseback
control transfer) and seals a SHA-256 dual-graph ``FederatedProofCertificate``.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Mapping

from open_gaap_rules.calculators.asc606_math import compute_relative_ssp_allocation
from open_gaap_rules.calculators.asc842_math import populate_asc842_computed_fields
from open_gaap_rules.federation.handoff_guard import (
    HARD_MAX_CALL_DEPTH,
    validate_handoff_envelope,
)
from open_gaap_rules.opa_runner import OPARunner
from open_gaap_rules.paths import get_engine_git_sha, get_engine_version
from open_gaap_rules.proofs.compiler import (
    _effective_policy_dict,
    canonical_sha256,
    compile_proof,
)
from open_gaap_rules.proofs.verifier import ProofVerificationResult, verify_proof

FEDERATED_SCHEMA_VERSION = "1.0.0"


def _build_asc606_sale_control_payload(
    *,
    lease_id: str,
    as_of_date: str,
    entity_type: str,
    ctx: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a schema-valid ASC 606 canonical contract payload for an 842-40-25-1 sale control check."""
    inputs = ctx.get("asc606_sale_control_transfer_inputs") or {}
    sale_price = float(ctx.get("sale_price_usd") or 0.0)
    if sale_price <= 0:
        sale_price = float(ctx.get("asset_fair_value_at_sale_usd") or 1.0)

    def _tri(key: str, default: str = "YES") -> str:
        val = inputs.get(key)
        if val is True:
            return "YES"
        if val is False:
            return "NO"
        if isinstance(val, str) and val in {"YES", "NO", "UNCLEAR"}:
            return val
        return default

    enforceable = _tri("sale_contract_enforceable", "YES")
    collectible = _tri("sale_collectibility_probable", "YES")
    buyer_control = _tri("buyer_obtains_legal_title_and_risks_rewards", "YES")
    accept_uncertain = _tri("buyer_acceptance_substantive_uncertain", "NO")

    approval_form = (
        "EXECUTED_WRITTEN_CONTRACT"
        if enforceable == "YES"
        else ("UNEXECUTED_DRAFT" if enforceable == "NO" else "ORAL_OR_IMPLIED")
    )
    credit_tier = (
        "INVESTMENT_GRADE"
        if collectible == "YES"
        else ("DISTRESSED_OR_DEFAULT" if collectible == "NO" else "SUB_INVESTMENT_GRADE")
    )
    has_accept_clause = buyer_control == "NO" or accept_uncertain in {"YES", "UNCLEAR"}
    accept_verif = (
        "NO_SUBJECTIVE_CUSTOMER_SATISFACTION"
        if buyer_control == "NO"
        else ("UNCLEAR" if accept_uncertain == "UNCLEAR" else ("NO_SUBJECTIVE_CUSTOMER_SATISFACTION" if accept_uncertain == "YES" else "NOT_APPLICABLE"))
    )

    return {
        "case_id": f"FED-SLB-606-{lease_id}",
        "as_of_date": as_of_date,
        "reporting_framework": "US_GAAP",
        "entity_type": entity_type,
        "facts": {
            "scope": {
                "contract_counterparty_is_customer": True,
                "contract_counterparty_is_collaborator_sharing_risks": False,
                "contains_lease_component_asc842": False,
                "contains_insurance_component_asc944": False,
                "contains_financial_instrument_asc310_815_860": False,
                "contains_guarantee_asc460": False,
                "is_nonmonetary_exchange_between_same_line_of_business": False,
                "contains_asc606_goods_or_services": True,
                "other_standard_specifies_separation_or_initial_measurement": "NOT_APPLICABLE",
            },
            "contract_terms": {
                "enforceability": {
                    "approval_form": approval_form,
                    "parties_committed_to_perform": enforceable != "NO",
                    "legal_enforceability_disputed": False,
                    "customary_business_practice_history": False,
                },
                "identifiable_rights_to_goods_or_services": "YES",
                "identifiable_payment_terms": "YES",
                "commercial_substance_expected_cash_flow_change": "CLEAR_ECONOMIC_CHANGE",
                "collectibility": {
                    "customer_credit_tier": credit_tier,
                    "upfront_deposit_or_collateral_covers_exposure": False,
                    "prior_writeoffs_or_bankruptcy_indicator": collectible == "NO",
                    "explicit_or_implicit_price_concession_history": False,
                },
                "termination_rights": {
                    "stated_duration_months": 1,
                    "either_party_can_terminate_without_compensation": False,
                    "customer_can_terminate_for_convenience": False,
                    "termination_penalty_type": "NONE",
                    "enforceable_notice_period_months": 1,
                },
                "cash_before_contract": {
                    "nonrefundable_cash_received": False,
                    "entity_has_remaining_obligation_to_transfer": False,
                    "contract_terminated_and_nonrefundable": False,
                    "consideration_received_substantially_all_and_nonrefundable": False,
                },
                "related_contracts": {
                    "entered_at_or_near_same_time_with_same_customer": False,
                    "negotiated_as_package_single_commercial_objective": False,
                    "consideration_interdependent_across_contracts": False,
                    "goods_or_services_form_single_po_across_contracts": False,
                },
            },
            "promised_items": [
                {
                    "item_id": "SLB-ASSET-SALE",
                    "description": "Underlying asset transfer in sale-leaseback transaction.",
                    "item_category": "HARDWARE_OR_GOOD",
                    "sold_standalone_in_catalog": True,
                    "customer_can_benefit_with_readily_available_resources": "YES",
                    "requires_significant_integration_service": "NO",
                    "significantly_modifies_or_customizes_existing_items": "NO",
                    "highly_interdependent_or_interrelated": "NO",
                    "part_of_single_series_under_25_14b": "NO",
                    "ip_license_terms": {
                        "has_significant_standalone_functionality": False,
                        "functionality_derived_from_ongoing_entity_activities": False,
                        "entity_expected_to_undertake_activities_changing_ip_form_or_functionality": False,
                        "customer_ability_to_benefit_depends_on_ongoing_activities": False,
                        "license_term_type": "NOT_APPLICABLE",
                        "consideration_includes_sales_or_usage_based_royalty": False,
                        "ip_license_is_predominant_item_for_royalty": "NOT_APPLICABLE",
                    },
                    "over_time_facts": {
                        "customer_simultaneously_receives_and_consumes_benefits": "NO",
                        "another_entity_would_not_need_to_reperform_work": "NO",
                        "entity_creates_or_enhances_asset_customer_controls": "NO",
                        "asset_has_alternative_use_to_entity": "YES",
                        "enforceable_right_to_payment_for_performance_completed": False,
                        "termination_payment_includes_reasonable_profit_margin": "NO_PAYMENT_RIGHT",
                    },
                    "point_in_time_facts": {
                        "has_customer_acceptance_clause": has_accept_clause,
                        "acceptance_criteria_objectively_verifiable_by_entity": accept_verif,
                        "is_bill_and_hold_arrangement": False,
                        "bill_and_hold_substantive_reason_customer_requested": False,
                        "bill_and_hold_product_separately_identified": False,
                        "bill_and_hold_ready_for_physical_transfer": False,
                        "bill_and_hold_entity_cannot_use_or_redirect_product": False,
                        "legal_title_transferred": buyer_control == "YES",
                        "physical_possession_transferred": buyer_control == "YES",
                        "significant_risks_and_rewards_transferred": buyer_control == "YES",
                    },
                }
            ],
            "pricing_terms": {
                "payment_currency": "USD",
                "has_variable_consideration": False,
                "has_significant_financing_terms": False,
                "consideration_payable_to_customer": False,
                "fixed_consideration_usd": sale_price,
                "sales_taxes_collected_from_customer": False,
            },
        },
        "evidence_map": [],
        "computed": {
            "total_contract_price_usd": sale_price,
            "nonrefundable_cash_received_usd": 0,
            "termination_penalty_usd": 0,
            "termination_penalty_pct_of_remaining": 0,
        },
        "resolved_judgments": {},
    }


def _build_asc606_15_42b_combined_payload(
    *,
    lease_id: str,
    as_of_date: str,
    entity_type: str,
    ctx: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a schema-valid ASC 606 canonical contract payload for a combined 15-42B predominant service."""
    total_consid = float(ctx.get("total_contract_consideration_usd") or 100000.0)
    return {
        "case_id": f"FED-15-42B-606-{lease_id}",
        "as_of_date": as_of_date,
        "reporting_framework": "US_GAAP",
        "entity_type": entity_type,
        "facts": {
            "scope": {
                "contract_counterparty_is_customer": True,
                "contract_counterparty_is_collaborator_sharing_risks": False,
                "contains_lease_component_asc842": False,
                "contains_insurance_component_asc944": False,
                "contains_financial_instrument_asc310_815_860": False,
                "contains_guarantee_asc460": False,
                "is_nonmonetary_exchange_between_same_line_of_business": False,
                "contains_asc606_goods_or_services": True,
                "other_standard_specifies_separation_or_initial_measurement": "NOT_APPLICABLE",
            },
            "contract_terms": {
                "enforceability": {
                    "approval_form": "EXECUTED_WRITTEN_CONTRACT",
                    "parties_committed_to_perform": True,
                    "legal_enforceability_disputed": False,
                    "customary_business_practice_history": False,
                },
                "identifiable_rights_to_goods_or_services": "YES",
                "identifiable_payment_terms": "YES",
                "commercial_substance_expected_cash_flow_change": "CLEAR_ECONOMIC_CHANGE",
                "collectibility": {
                    "customer_credit_tier": "INVESTMENT_GRADE",
                    "upfront_deposit_or_collateral_covers_exposure": False,
                    "prior_writeoffs_or_bankruptcy_indicator": False,
                    "explicit_or_implicit_price_concession_history": False,
                },
                "termination_rights": {
                    "stated_duration_months": 36,
                    "either_party_can_terminate_without_compensation": False,
                    "customer_can_terminate_for_convenience": False,
                    "termination_penalty_type": "NONE",
                    "enforceable_notice_period_months": 1,
                },
                "cash_before_contract": {
                    "nonrefundable_cash_received": False,
                    "entity_has_remaining_obligation_to_transfer": True,
                    "contract_terminated_and_nonrefundable": False,
                    "consideration_received_substantially_all_and_nonrefundable": False,
                },
                "related_contracts": {
                    "entered_at_or_near_same_time_with_same_customer": False,
                    "negotiated_as_package_single_commercial_objective": False,
                    "consideration_interdependent_across_contracts": False,
                    "goods_or_services_form_single_po_across_contracts": False,
                },
            },
            "promised_items": [
                {
                    "item_id": "COMBINED-15-42B-SERVICE",
                    "description": "Combined operating lease + predominant non-lease service under ASC 842-10-15-42B.",
                    "item_category": "SERVICE",
                    "sold_standalone_in_catalog": True,
                    "customer_can_benefit_with_readily_available_resources": "YES",
                    "requires_significant_integration_service": "NO",
                    "significantly_modifies_or_customizes_existing_items": "NO",
                    "highly_interdependent_or_interrelated": "NO",
                    "part_of_single_series_under_25_14b": "YES",
                    "ip_license_terms": {
                        "has_significant_standalone_functionality": False,
                        "functionality_derived_from_ongoing_entity_activities": False,
                        "entity_expected_to_undertake_activities_changing_ip_form_or_functionality": False,
                        "customer_ability_to_benefit_depends_on_ongoing_activities": False,
                        "license_term_type": "NOT_APPLICABLE",
                        "consideration_includes_sales_or_usage_based_royalty": False,
                        "ip_license_is_predominant_item_for_royalty": "NOT_APPLICABLE",
                    },
                    "over_time_facts": {
                        "customer_simultaneously_receives_and_consumes_benefits": "YES",
                        "another_entity_would_not_need_to_reperform_work": "YES",
                        "entity_creates_or_enhances_asset_customer_controls": "NO",
                        "asset_has_alternative_use_to_entity": "YES",
                        "enforceable_right_to_payment_for_performance_completed": False,
                        "termination_payment_includes_reasonable_profit_margin": "NO_PAYMENT_RIGHT",
                    },
                    "point_in_time_facts": {
                        "has_customer_acceptance_clause": False,
                        "acceptance_criteria_objectively_verifiable_by_entity": "NOT_APPLICABLE",
                        "is_bill_and_hold_arrangement": False,
                        "bill_and_hold_substantive_reason_customer_requested": False,
                        "bill_and_hold_product_separately_identified": False,
                        "bill_and_hold_ready_for_physical_transfer": False,
                        "bill_and_hold_entity_cannot_use_or_redirect_product": False,
                        "legal_title_transferred": False,
                        "physical_possession_transferred": False,
                        "significant_risks_and_rewards_transferred": False,
                    },
                }
            ],
            "pricing_terms": {
                "payment_currency": "USD",
                "has_variable_consideration": False,
                "has_significant_financing_terms": False,
                "consideration_payable_to_customer": False,
                "fixed_consideration_usd": total_consid,
                "sales_taxes_collected_from_customer": False,
            },
        },
        "evidence_map": [],
        "computed": {
            "total_contract_price_usd": total_consid,
            "nonrefundable_cash_received_usd": 0,
            "termination_penalty_usd": 0,
            "termination_penalty_pct_of_remaining": 0,
        },
        "resolved_judgments": {},
    }


def _execute_authorized_callee_port(
    *,
    envelope: Mapping[str, Any],
    meta_decision: Mapping[str, Any],
    raw_primary_facts: Mapping[str, Any],
    policy: Mapping[str, Any] | None,
    runner: OPARunner,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Execute the authorized ASC 606 callee port and return (injected_response, callee_proof_record)."""
    port = str(envelope["callee_port"])
    ctx = envelope.get("context_overrides") or {}
    lease_id = str(envelope["unit_of_account_id"])
    as_of_date = str(raw_primary_facts.get("as_of_date", "2026-01-01"))
    entity_type = str(raw_primary_facts.get("entity_type", "PBE"))

    if port == "allocate_lessor_components_ssp":
        total_consid = str(ctx.get("total_contract_consideration_usd", 0))
        schedule = list(ctx.get("lessor_component_ssp_schedule") or [])
        ssp_items = {
            str(item["component_id"]): str(item["standalone_selling_price_usd"])
            for item in schedule
        }
        allocated_map = compute_relative_ssp_allocation(total_consid, ssp_items)

        lease_total = Decimal("0.00")
        nonlease_total = Decimal("0.00")
        for item in schedule:
            cid = str(item["component_id"])
            alloc_val = allocated_map[cid]
            if item.get("component_type") == "LEASE":
                lease_total += alloc_val
            else:
                nonlease_total += alloc_val

        # Also evaluate ASC 606 Step 4 allocation gate via OPA read-only public port
        step4_input = {
            "facts": {
                "promised_items": [
                    {
                        "item_id": str(item["component_id"]),
                        "description": f"Lessor bundle component {item['component_id']}",
                        "item_category": "HARDWARE_OR_GOOD" if item.get("component_type") == "LEASE" else "SERVICE",
                        "sold_standalone_in_catalog": True,
                        "customer_can_benefit_with_readily_available_resources": "YES",
                        "requires_significant_integration_service": "NO",
                        "significantly_modifies_or_customizes_existing_items": "NO",
                        "highly_interdependent_or_interrelated": "NO",
                        "part_of_single_series_under_25_14b": "NO",
                    }
                    for item in schedule
                ],
                "allocation_terms": {
                    "ssp_observations": [
                        {
                            "item_id": str(item["component_id"]),
                            "has_observable_standalone_sales": True,
                            "observable_ssp_usd": float(item["standalone_selling_price_usd"]),
                            "standalone_price_variability": "NARROW_CORRIDOR",
                            "proposed_estimation_method": "OBSERVABLE_SSP",
                        }
                        for item in schedule
                    ],
                    "bundle_discount_terms": {
                        "has_bundle_discount": False,
                        "regularly_sells_each_distinct_item_standalone": True,
                        "regularly_sells_subset_at_discount": False,
                        "subset_item_ids": [],
                        "discount_substantially_same_as_standalone_subset_discount": "NOT_APPLICABLE",
                    },
                    "variable_allocation_terms": {
                        "has_variable_consideration_to_allocate": False,
                        "variable_terms_relate_specifically_to_subset": "NOT_APPLICABLE",
                        "target_item_ids": [],
                        "allocation_consistent_with_objective_32_28": "NOT_APPLICABLE",
                    },
                },
            },
            "computed": {
                "allocated_transaction_price_by_item": {k: float(v) for k, v in allocated_map.items()}
            },
            "resolved_judgments": {},
        }
        step4_query = (
            '{"effective_status": data.usgaap.asc606.step4_allocation.effective_status, '
            '"ssp_item_results": data.usgaap.asc606.step4_allocation.ssp_item_results, '
            '"cited_asc_pointers": data.usgaap.asc606.step4_allocation.cited_asc_pointers, '
            '"proof_trace": data.usgaap.asc606.step4_allocation.proof_trace}'
        )
        step4_decision = runner.eval_query(
            step4_query,
            step4_input,
            company_policy_override=policy,
        )
        injected = {
            "allocated_lease_consideration_usd": float(lease_total),
            "allocated_nonlease_consideration_usd": float(nonlease_total),
            "allocated_by_component_usd": {k: str(v) for k, v in allocated_map.items()},
            "asc606_step4_status": step4_decision.get("effective_status"),
        }
        callee_record = {
            "handoff_id": envelope["handoff_id"],
            "callee_topic": "ASC_606",
            "callee_port": port,
            "execution_kind": "BOUNDED_SUBROUTINE_PORT",
            "step4_decision": step4_decision,
            "injected_response": injected,
            "callee_result_sha256": canonical_sha256(
                {"step4_decision": step4_decision, "injected_response": injected}
            ),
        }
        return injected, callee_record

    if port == "route_combined_operating_predominance":
        if meta_decision.get("status") == "COLLISION_UNRESOLVED":
            injected = {
                "routed_topic": "META_H001_UNRESOLVED",
                "handoff_id": meta_decision.get("handoff_id"),
                "meta_rule_code": meta_decision.get("rule_code"),
            }
            callee_record = {
                "handoff_id": envelope["handoff_id"],
                "callee_topic": "META_PRECEDENCE",
                "callee_port": port,
                "execution_kind": "META_H001_ESCALATION",
                "injected_response": injected,
                "callee_result_sha256": canonical_sha256(injected),
            }
            return injected, callee_record

        if meta_decision.get("primary_topic") == "ASC_606":
            asc606_payload = _build_asc606_15_42b_combined_payload(
                lease_id=lease_id,
                as_of_date=as_of_date,
                entity_type=entity_type,
                ctx=ctx,
            )
            callee_cert = compile_proof(
                asc606_payload,
                policy=policy,
                opa_runner=runner,
                topic="asc606",
            )
            injected = {
                "routed_topic": "ASC_606",
                "meta_rule_code": meta_decision.get("rule_code"),
                "asc606_pipeline_status": callee_cert["conclusion"].get("pipeline_status"),
                "callee_conclusion_sha256": canonical_sha256(callee_cert["conclusion"]),
            }
            callee_record = {
                "handoff_id": envelope["handoff_id"],
                "callee_topic": "ASC_606",
                "callee_port": port,
                "execution_kind": "FULL_TOPIC_PROOF",
                "callee_input": asc606_payload,
                "callee_proof": callee_cert,
                "injected_response": injected,
                "callee_result_sha256": callee_cert["provenance"]["certificate_sha256"],
            }
            return injected, callee_record

        injected = {
            "routed_topic": "ASC_842",
            "meta_rule_code": meta_decision.get("rule_code"),
        }
        callee_record = {
            "handoff_id": envelope["handoff_id"],
            "callee_topic": "ASC_842",
            "callee_port": port,
            "execution_kind": "RETAINED_IN_CALLER",
            "injected_response": injected,
            "callee_result_sha256": canonical_sha256(injected),
        }
        return injected, callee_record

    if port == "evaluate_sale_leaseback_control":
        asc606_payload = _build_asc606_sale_control_payload(
            lease_id=lease_id,
            as_of_date=as_of_date,
            entity_type=entity_type,
            ctx=ctx,
        )
        callee_cert = compile_proof(
            asc606_payload,
            policy=policy,
            opa_runner=runner,
            topic="asc606",
        )
        c_dec = callee_cert["conclusion"]
        c_status = str(c_dec.get("pipeline_status", ""))
        item_outcomes = c_dec.get("item_recognition_outcomes") or {}
        sale_item_outcome = item_outcomes.get("SLB-ASSET-SALE", "")

        if c_status == "RESOLVED_END_TO_END" and sale_item_outcome in {
            "POINT_IN_TIME_25_30",
            "POINT_IN_TIME_RECOGNIZED_25_30",
        }:
            ctrl = "YES"
        elif c_status in {"CONTRACT_NOT_EXIST", "OUT_OF_SCOPE"} or (
            c_status == "RESOLVED_END_TO_END"
            and sale_item_outcome not in {"POINT_IN_TIME_25_30", "POINT_IN_TIME_RECOGNIZED_25_30"}
        ):
            ctrl = "NO"
        else:
            ctrl = "UNCLEAR"

        injected = {
            "control_transferred": ctrl,
            "asc606_pipeline_status": c_status,
            "asc606_item_outcome": sale_item_outcome,
            "callee_conclusion_sha256": canonical_sha256(callee_cert["conclusion"]),
        }
        callee_record = {
            "handoff_id": envelope["handoff_id"],
            "callee_topic": "ASC_606",
            "callee_port": port,
            "execution_kind": "FULL_TOPIC_PROOF",
            "callee_input": asc606_payload,
            "callee_proof": callee_cert,
            "injected_response": injected,
            "callee_result_sha256": callee_cert["provenance"]["certificate_sha256"],
        }
        return injected, callee_record

    raise ValueError(f"Unsupported federated callee_port '{port}'.")


def _build_meta_precedence_input(
    envelope: Mapping[str, Any],
    shared_context: Mapping[str, Any] | None,
) -> dict[str, Any]:
    port = str(envelope["callee_port"])
    ctx = envelope.get("context_overrides") or {}
    event: dict[str, Any] = {"federated_port": port}
    if port == "allocate_lessor_components_ssp":
        event["requires_ssp_allocation_subroutine"] = True
    elif port == "route_combined_operating_predominance":
        event["nonlease_component_is_predominant"] = ctx.get(
            "nonlease_component_is_predominant", "UNCLEAR"
        )
    return {
        "shared_context": copy.deepcopy(dict(shared_context)) if shared_context else {},
        "event": event,
        "claiming_topics": [str(envelope["caller_topic"]), str(envelope["callee_topic"])],
    }


def _seal_federated_proof(doc: dict[str, Any]) -> dict[str, Any]:
    sealed = copy.deepcopy(doc)
    sealed["provenance"]["federated_certificate_sha256"] = ""
    digest = canonical_sha256(sealed)
    sealed["provenance"]["federated_certificate_sha256"] = digest
    return sealed


def compile_federated_proof(
    primary_topic: str,
    facts: Mapping[str, Any],
    *,
    shared_context: Mapping[str, Any] | None = None,
    policy: Mapping[str, Any] | None = None,
    resolved_judgments: Mapping[str, Any] | None = None,
    opa_runner: OPARunner | None = None,
) -> dict[str, Any]:
    """Execute primary topic + cycle-guarded inter-topic handoffs and emit a sealed Dual-Graph Proof."""
    topic_norm = primary_topic.strip().lower()
    if topic_norm not in {"asc606", "asc842"}:
        raise ValueError(f"Unsupported primary_topic '{primary_topic}'.")

    runner = opa_runner or OPARunner()
    effective_policy = _effective_policy_dict(policy)

    working_facts = copy.deepcopy(dict(facts))
    raw_for_hash = copy.deepcopy(working_facts)
    raw_for_hash.pop("resolved_judgments", None)
    if shared_context is not None:
        raw_for_hash["shared_context"] = copy.deepcopy(dict(shared_context))

    federated_responses: dict[str, Any] = copy.deepcopy(
        working_facts.get("federated_responses") or {}
    )
    meta_precedence_decisions: list[dict[str, Any]] = []
    handoff_trace: list[dict[str, Any]] = []
    callee_proofs: list[dict[str, Any]] = []

    for _round in range(HARD_MAX_CALL_DEPTH):
        probe_input = copy.deepcopy(working_facts)
        if federated_responses:
            probe_input["federated_responses"] = copy.deepcopy(federated_responses)
        if shared_context is not None:
            probe_input["shared_context"] = copy.deepcopy(dict(shared_context))
        if resolved_judgments:
            rj = copy.deepcopy(probe_input.get("resolved_judgments") or {})
            rj.update(copy.deepcopy(dict(resolved_judgments)))
            probe_input["resolved_judgments"] = rj

        if topic_norm == "asc842":
            enriched_probe, _ = populate_asc842_computed_fields(
                probe_input, shared_context=probe_input.get("shared_context")
            )
            probe_decision = runner.eval_asc842_pipeline(
                enriched_probe, company_policy_override=policy
            )
        else:
            probe_decision = runner.eval_pipeline(
                probe_input, company_policy_override=policy
            )

        outbound = list(probe_decision.get("outbound_handoffs") or [])
        if not outbound:
            break

        progressed = False
        for env in outbound:
            val_res = validate_handoff_envelope(env)
            if not val_res.valid:
                raise ValueError(
                    f"HandoffEnvelope rejected ({val_res.error_code}): {'; '.join(val_res.errors)}"
                )
            port = str(env["callee_port"])
            if port in federated_responses:
                continue

            meta_input = _build_meta_precedence_input(env, shared_context)
            meta_dec = runner.eval_meta_precedence(meta_input)
            meta_precedence_decisions.append(
                {
                    "handoff_id": env["handoff_id"],
                    "meta_input": meta_input,
                    "meta_decision": meta_dec,
                }
            )

            injected, callee_record = _execute_authorized_callee_port(
                envelope=env,
                meta_decision=meta_dec,
                raw_primary_facts=working_facts,
                policy=policy,
                runner=runner,
            )
            federated_responses[port] = injected
            handoff_trace.append(
                {
                    "envelope": copy.deepcopy(env),
                    "validation": {"valid": True, "error_code": None},
                    "meta_rule_code": meta_dec.get("rule_code"),
                    "injected_response": injected,
                }
            )
            callee_proofs.append(callee_record)
            progressed = True

        if not progressed:
            break

    final_primary_facts = copy.deepcopy(working_facts)
    if federated_responses:
        final_primary_facts["federated_responses"] = copy.deepcopy(federated_responses)

    primary_proof = compile_proof(
        final_primary_facts,
        policy=policy,
        resolved_judgments=resolved_judgments,
        opa_runner=runner,
        topic=topic_norm,
        shared_context=shared_context,
    )

    all_callees_complete = all(
        cp.get("callee_proof", {}).get("proof_status", "PROOF_VALID_COMPLETE")
        == "PROOF_VALID_COMPLETE"
        for cp in callee_proofs
    )
    fed_status = (
        "FEDERATED_PROOF_VALID_COMPLETE"
        if (primary_proof["proof_status"] == "PROOF_VALID_COMPLETE" and all_callees_complete)
        else "FEDERATED_PROOF_INCOMPLETE_BLOCKED"
    )

    doc = {
        "schema_version": FEDERATED_SCHEMA_VERSION,
        "ip_provenance": "ORIGINAL_CPA_AUTHORED",
        "primary_topic": topic_norm,
        "federated_status": fed_status,
        "provenance": {
            "engine_version": get_engine_version(),
            "engine_git_sha": get_engine_git_sha(),
            "input_facts_sha256": canonical_sha256(raw_for_hash),
            "policy_sha256": canonical_sha256(effective_policy),
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "federated_certificate_sha256": "",
        },
        "primary_proof": primary_proof,
        "meta_precedence_decisions": meta_precedence_decisions,
        "handoff_trace": handoff_trace,
        "callee_proofs": callee_proofs,
    }
    return _seal_federated_proof(doc)


def verify_federated_proof(
    federated_proof: Mapping[str, Any],
    raw_facts: Mapping[str, Any],
    *,
    shared_context: Mapping[str, Any] | None = None,
    policy: Mapping[str, Any] | None = None,
    opa_runner: OPARunner | None = None,
) -> ProofVerificationResult:
    """Independently verify a Dual-Graph FederatedProofCertificate with zero LLM calls."""
    runner = opa_runner or OPARunner()
    errors: list[str] = []
    checks_passed: list[str] = []

    # 1. Outer cryptographic seal check
    unsealed = copy.deepcopy(dict(federated_proof))
    expected_outer = unsealed.get("provenance", {}).get("federated_certificate_sha256", "")
    unsealed["provenance"]["federated_certificate_sha256"] = ""
    if canonical_sha256(unsealed) != expected_outer:
        errors.append("TAMPER_DETECTED: federated_certificate_sha256 mismatch.")

    # 2. Input facts & policy digest check
    raw_for_hash = copy.deepcopy(dict(raw_facts))
    raw_for_hash.pop("resolved_judgments", None)
    if shared_context is not None:
        raw_for_hash["shared_context"] = copy.deepcopy(dict(shared_context))
    if federated_proof["provenance"]["input_facts_sha256"] != canonical_sha256(raw_for_hash):
        errors.append("TAMPER_DETECTED: federated input_facts_sha256 mismatch.")

    effective_policy = _effective_policy_dict(policy)
    if federated_proof["provenance"]["policy_sha256"] != canonical_sha256(effective_policy):
        errors.append("TAMPER_DETECTED: federated policy_sha256 mismatch.")

    if not errors:
        checks_passed.append("FEDERATED_PROVENANCE_SEAL")

    # 3. Re-validate every HandoffEnvelope, Meta Precedence verdict, and Callee execution
    meta_by_id = {
        m["handoff_id"]: m for m in federated_proof.get("meta_precedence_decisions", [])
    }
    callee_by_id = {c["handoff_id"]: c for c in federated_proof.get("callee_proofs", [])}
    replayed_fed_responses: dict[str, Any] = {}

    for entry in federated_proof.get("handoff_trace", []):
        env = entry["envelope"]
        val_res = validate_handoff_envelope(env)
        if not val_res.valid:
            errors.append(
                f"HANDOFF_INVALID ({val_res.error_code}): {'; '.join(val_res.errors)}"
            )
            continue

        hid = env["handoff_id"]
        meta_rec = meta_by_id.get(hid)
        if not meta_rec:
            errors.append(f"MISSING_META_PRECEDENCE: no meta decision recorded for {hid}.")
            continue

        replayed_meta = runner.eval_meta_precedence(meta_rec["meta_input"])
        if replayed_meta != meta_rec["meta_decision"]:
            errors.append(f"META_PRECEDENCE_DIVERGENCE: replayed verdict differs for {hid}.")
            continue

        replayed_injected, replayed_callee = _execute_authorized_callee_port(
            envelope=env,
            meta_decision=replayed_meta,
            raw_primary_facts=raw_facts,
            policy=policy,
            runner=runner,
        )
        if replayed_injected != entry["injected_response"]:
            errors.append(
                f"TAMPER_DETECTED: injected federated response mutated for handoff {hid}."
            )
            continue

        recorded_callee = callee_by_id.get(hid)
        if not recorded_callee:
            errors.append(f"MISSING_CALLEE_PROOF: no callee record for {hid}.")
            continue

        if recorded_callee.get("execution_kind") == "FULL_TOPIC_PROOF":
            c_ver = verify_proof(
                recorded_callee["callee_proof"],
                recorded_callee["callee_input"],
                policy=policy,
                opa_runner=runner,
                topic="asc606",
            )
            if not c_ver.valid:
                errors.append(f"CALLEE_PROOF_INVALID ({hid}): {'; '.join(c_ver.errors)}")
                continue
        elif recorded_callee.get("callee_result_sha256") != replayed_callee.get("callee_result_sha256"):
            errors.append(f"TAMPER_DETECTED: callee_result_sha256 mismatch for {hid}.")
            continue

        replayed_fed_responses[str(env["callee_port"])] = replayed_injected

    if not errors:
        checks_passed.append("HANDOFF_AND_CALLEE_VERIFICATION")

    # 4. Independently verify Primary ProofCertificate with verified federated_responses
    primary_topic = str(federated_proof["primary_topic"])
    primary_raw = copy.deepcopy(dict(raw_facts))
    if replayed_fed_responses:
        primary_raw["federated_responses"] = replayed_fed_responses
    p_ver = verify_proof(
        federated_proof["primary_proof"],
        primary_raw,
        policy=policy,
        opa_runner=runner,
        topic=primary_topic,
        shared_context=shared_context,
    )
    if not p_ver.valid:
        errors.extend([f"PRIMARY_PROOF: {e}" for e in p_ver.errors])
    else:
        checks_passed.append("PRIMARY_PROOF_VERIFIED")

    return ProofVerificationResult(
        valid=len(errors) == 0,
        errors=errors,
        checks_passed=checks_passed,
    )
