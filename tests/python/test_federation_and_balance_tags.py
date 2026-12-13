"""Wave B tests: shared_context, handoff_envelope cycle/depth guards, 4-tier router, and balance tags."""

from __future__ import annotations

import copy
import json

from jsonschema import Draft202012Validator

from open_gaap_rules.federation import validate_handoff_envelope
from open_gaap_rules.opa_runner import OPARunner
from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.proofs import canonical_sha256

PATHS = get_engine_paths()
EXAMPLES_DIR = PATHS.engine_root / "examples" / "conformance"


def _sample_shared_context(*, entity_is_pbe: str = "YES", related_party: str = "NO") -> dict:
    return {
        "entity": {
            "entity_id": "ENT-ACME-US",
            "entity_is_pbe": entity_is_pbe,
            "functional_currency": "USD",
            "reporting_basis": "US_GAAP",
            "industry_classification": "ENTERPRISE_SAAS",
            "company_policy_sha256": canonical_sha256({"policy": "v1"}),
        },
        "transaction": {
            "transaction_id": "TXN-2026-0001",
            "transaction_date": "2026-06-01",
            "counterparty_is_related_party": related_party,
            "entities_under_common_control": "NO",
            "total_consideration_usd": 120000,
            "contains_noncash_equity_consideration": "NO",
            "involves_identified_physical_asset": "NO",
            "counterparty_entity_id": "ENT-SUB-EU" if related_party == "YES" else None,
        },
        "cohorts": {
            "customer_segment_id": "SEG-ENT",
            "sku_id": "SKU-SAAS-12M",
            "equity_plan_id": None,
            "investment_portfolio_id": None,
        },
    }


def test_shared_context_schema_independent_and_validates_pbe_and_private_entities() -> None:
    schema = json.loads(PATHS.shared_context_schema.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    validator.validate(_sample_shared_context(entity_is_pbe="YES"))
    validator.validate(_sample_shared_context(entity_is_pbe="NO", related_party="YES"))

    # Confirm shared_context was NOT embedded into asc606_contract_core.schema.json
    core_schema = json.loads(PATHS.contract_core_schema.read_text(encoding="utf-8"))
    assert "shared_context" not in core_schema["properties"]


def test_handoff_envelope_valid_cycle_detection_and_depth_ceiling() -> None:
    base_env = {
        "handoff_id": "HND-2026-001",
        "handoff_type": "SUBROUTINE_DELEGATION",
        "authority_pointer": "ASC 842-10-15-33",
        "caller_topic": "ASC_842",
        "caller_node_id": "ASC842-G005",
        "callee_topic": "ASC_606",
        "callee_port": "step4_allocation.decision",
        "unit_of_account_id": "CONTRACT-100",
        "call_stack": [
            {"topic": "ASC_842", "port": "lease_scope.decision", "unit_of_account_id": "CONTRACT-100"}
        ],
        "call_depth": 1,
        "max_call_depth": 3,
        "context_overrides": {},
        "payload_sha256": canonical_sha256({"contract": "CONTRACT-100"}),
    }
    ok = validate_handoff_envelope(base_env)
    assert ok.valid is True
    assert ok.error_code is None

    # Cycle detection: callee already present in call_stack
    cyclic = copy.deepcopy(base_env)
    cyclic["call_stack"].append(
        {"topic": "ASC_606", "port": "step4_allocation.decision", "unit_of_account_id": "CONTRACT-100"}
    )
    cyclic["call_depth"] = 2
    res_cyc = validate_handoff_envelope(cyclic)
    assert res_cyc.valid is False
    assert res_cyc.error_code == "CYCLE_DETECTED_ERROR"

    # Depth ceiling exceeded (> 3)
    deep = copy.deepcopy(base_env)
    deep["call_depth"] = 4
    res_deep = validate_handoff_envelope(deep)
    assert res_deep.valid is False
    assert res_deep.error_code == "MAX_DEPTH_EXCEEDED_ERROR"


def test_meta_precedence_router_via_opa_runner_all_tiers_and_pbe_propagation() -> None:
    runner = OPARunner()

    # Tier 1 common control + private company PBE=NO propagation
    ctx_priv = _sample_shared_context(entity_is_pbe="NO")
    ctx_priv["transaction"]["entities_under_common_control"] = "YES"
    r1 = runner.eval_meta_precedence(
        {
            "shared_context": ctx_priv,
            "event": {"is_acquisition_or_transfer": True, "acquired_set_is_business": "YES"},
            "claiming_topics": ["ASC_805_10", "ASC_805_50"],
        }
    )
    assert r1["tier"] == 1
    assert r1["primary_topic"] == "ASC_805_50"
    assert r1["pbe_private_company_elections_eligible"] is True

    # Tier 2 ASU 2021-08 acquired revenue contract delegation
    r2 = runner.eval_meta_precedence(
        {
            "shared_context": _sample_shared_context(entity_is_pbe="YES"),
            "event": {
                "is_acquisition_or_transfer": True,
                "acquired_item_class": "ACQUIRED_CONTRACT_ASSET_OR_LIABILITY",
            },
            "claiming_topics": ["ASC_805_20", "ASC_606"],
        }
    )
    assert r2["tier"] == 2
    assert r2["handoff_type"] == "SUBROUTINE_DELEGATION"
    assert r2["callee_topic"] == "ASC_606"

    # Tier 4 ASU 2025-07 post-unconditional lifecycle handoff
    ctx_eq = _sample_shared_context(entity_is_pbe="YES")
    ctx_eq["transaction"]["contains_noncash_equity_consideration"] = "YES"
    r4 = runner.eval_meta_precedence(
        {
            "shared_context": ctx_eq,
            "event": {"unconditional_right": "YES", "post_vesting_target_topic": "ASC_815"},
            "claiming_topics": ["ASC_606", "ASC_815"],
        }
    )
    assert r4["tier"] == 4
    assert r4["handoff_type"] == "TEMPORAL_LIFECYCLE_HANDOFF"
    assert r4["callee_topic"] == "ASC_815"

    # Safety valve META-H001
    r_col = runner.eval_meta_precedence(
        {"event": {}, "claiming_topics": ["ASC_350", "ASC_730"]}
    )
    assert r_col["status"] == "COLLISION_UNRESOLVED"
    assert r_col["handoff_id"] == "META-H001"


def test_asc606_pipeline_emits_schema_valid_balance_metadata_tags_and_intercompany_propagation() -> None:
    ex01 = json.loads((EXAMPLES_DIR / "ex01_saas_pcs_baseline.json").read_text(encoding="utf-8"))
    payload = copy.deepcopy(ex01["input"])
    payload["shared_context"] = _sample_shared_context(entity_is_pbe="YES", related_party="YES")

    runner = OPARunner()
    dec = runner.eval_pipeline(
        payload,
        company_policy_override={
            "asc340_40": {"elect_short_term_commission_expedient": False}
        },
    )
    tags = dec["balance_metadata_tags"]

    bal_schema = json.loads(PATHS.balance_metadata_schema.read_text(encoding="utf-8"))
    Draft202012Validator(bal_schema).validate(tags)

    # ASC 830 FX monetary vs. non-monetary checks
    assert tags["contract_liability"]["fx_monetary_class"] == "NON_MONETARY"
    assert tags["contract_liability"]["tax_basis_rule_tag"] == "DEFERRED_REV_451C"
    assert tags["trade_receivable"]["fx_monetary_class"] == "MONETARY"
    # Capitalized ASC 340-40 commission tag emitted when capitalized
    assert tags["capitalized_commission_340_40"]["fx_monetary_class"] == "NON_MONETARY"
    assert tags["capitalized_commission_340_40"]["tax_basis_rule_tag"] == "CAP_COMMISSION_340_40"
    # ASC 810/323 intercompany counterparty propagated from optional shared_context
    assert tags["trade_receivable"]["counterparty_entity_id"] == "ENT-SUB-EU"
    assert tags["revenue"]["counterparty_entity_id"] == "ENT-SUB-EU"
