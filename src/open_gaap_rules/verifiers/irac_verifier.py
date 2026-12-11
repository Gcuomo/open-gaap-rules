"""Deterministic Verification Gates (G-01 through G-07) for IRAC+ v2 memos.

Enforces the fail-fast audit-ready verification contract from ARCHITECTURE.md:
- G-01: JSON Schema Draft 2020-12 conformance against schemas/irac_plus_v2.schema.json.
- G-02: 100% active ASC registry membership (blocks fabricated, superseded, and IFRS bleed).
- G-03: Verbatim evidential quote grounding against source documents.
- G-04: 100% referential integrity for cited_fact_ids, cited_guidance_ids, cited_policy_ids.
- G-05: Exact decimal.Decimal balanced journal entries and financial-statement tie-out.
- G-06: Verbatim company policy excerpt grounding against policy manual texts.
- G-07: Zero authority laundering (Tier 3/4 sources never authoritative or overriding Tier 1).
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Mapping, Sequence

from jsonschema import Draft202012Validator

from open_gaap_rules.paths import get_engine_paths

_ENGINE_PATHS = get_engine_paths()
REPO_ROOT = _ENGINE_PATHS.engine_root
DEFAULT_SCHEMA_PATH = _ENGINE_PATHS.irac_schema
DEFAULT_REGISTRY_PATH = _ENGINE_PATHS.active_registry

CENT = Decimal("0.01")
ZERO = Decimal("0.00")

NON_AUTHORITATIVE_TIERS: frozenset[str] = frozenset(
    {
        "TIER_3_QUASI_AUTHORITATIVE",
        "TIER_4_NON_AUTHORITATIVE",
    }
)

AUTHORITATIVE_TIERS: frozenset[str] = frozenset(
    {
        "TIER_1_AUTHORITATIVE_PRIMARY",
        "TIER_2_AUTHORITATIVE_REGULATORY",
    }
)

CROSS_FRAMEWORK_PREFIXES: tuple[str, ...] = ("IFRS", "IAS", "IFRIC", "SIC")

NON_PRIMARY_SOURCE_MARKERS: re.Pattern[str] = re.compile(
    r"\b(PWC|VIEWPOINT|DELOITTE|DART|EY|KPMG|BIG\s*4|TRG|OCA|AICPA)\b",
    re.IGNORECASE,
)

# Canonical 1:1 map of Pass-2 Rego verdict enums aligned with
# schemas/asc606_mod_primitives.schema.json and schemas/asc606_contract_core.schema.json.
GATE_ALLOWED_VERDICTS: dict[str, tuple[str, ...]] = {
    "existing_formula": ("EXISTING_CONTRACT_OPERATION", "CONTRACT_MODIFICATION"),
    "enforceability": ("ENFORCEABLE_APPROVED", "SCOPE_APPROVED_PRICE_PENDING", "NOT_ENFORCEABLE"),
    "pricing": ("REFLECTS_SSP", "DOES_NOT_REFLECT_SSP"),
    "distinctness": ("ALL_DISTINCT", "NONE_DISTINCT", "MIXED_DISTINCT_AND_NON_DISTINCT"),
    "step0_scope": ("IN_SCOPE_FULL", "PARTIAL_SCOPE_BIFURCATE", "OUT_OF_SCOPE"),
    "step1_enforceability": ("ENFORCEABLE", "NOT_ENFORCEABLE"),
    "step1_rights_and_payment": ("IDENTIFIABLE", "NOT_IDENTIFIABLE"),
    "step1_commercial_substance": ("HAS_COMMERCIAL_SUBSTANCE", "NO_COMMERCIAL_SUBSTANCE"),
    "step1_collectibility": ("COLLECTIBLE_PROBABLE", "NOT_COLLECTIBLE"),
    "step1_termination_penalty": ("SUBSTANTIVE_PENALTY_FULL_TERM", "NON_SUBSTANTIVE_CAP_TO_NOTICE"),
    "step1_contract_combination": ("COMBINE_CONTRACTS", "SEPARATE_CONTRACTS"),
    "step2_item_distinctness": ("DISTINCT", "NON_DISTINCT"),
    "principal_agent_items": ("PRINCIPAL_GROSS", "AGENT_NET"),
    "warranties_and_rights_items": (
        "SERVICE_WARRANTY_DISTINCT_PO",
        "ASSURANCE_WARRANTY_ASC460",
        "MATERIAL_RIGHT_DISTINCT_PO",
        "NO_MATERIAL_RIGHT",
    ),
    "asc340_40_costs": (
        "CAPITALIZE_AND_AMORTIZE_OVER_INITIAL_TERM",
        "CAPITALIZE_AND_AMORTIZE_OVER_RENEWAL_LIFE",
        "EXPENSE_AS_INCURRED",
    ),
    "step3_vc_constraint": ("INCLUDE_UNCONSTRAINED", "CONSTRAIN_PARTIAL", "CONSTRAIN_TO_ZERO"),
    "step3_concession_history": ("NO_IMPLIED_CONCESSION", "IMPLIED_PRICE_CONCESSION_EXISTS"),
    "step3_financing": ("SIGNIFICANT_FINANCING_ADJUST", "NO_SIGNIFICANT_FINANCING"),
    "step3_noncash": ("MEASURE_AT_INCEPTION_FV", "MEASURE_VIA_PROMISED_SSP"),
    "step3_payable_to_customer": (
        "REDUCTION_OF_TRANSACTION_PRICE",
        "SEPARATE_PURCHASE_AT_FV",
        "SPLIT_PURCHASE_AND_REDUCTION",
    ),
    "step4_ssp_estimation": (
        "ADJUSTED_MARKET_ASSESSMENT",
        "EXPECTED_COST_PLUS_MARGIN",
        "RESIDUAL_APPROACH",
    ),
    "step4_discount_exception": (
        "ALLOCATE_DISCOUNT_TO_SUBSET_32_37",
        "ALLOCATE_DISCOUNT_PRO_RATA_32_36",
    ),
    "step4_variable_exception": (
        "ALLOCATE_VARIABLE_TO_SUBSET_32_40",
        "ALLOCATE_VARIABLE_PRO_RATA",
    ),
    "step5_items": (
        "ROYALTY_EXCEPTION_DEFER_UNTIL_SALE_OR_USAGE",
        "POINT_IN_TIME_FUNCTIONAL_IP",
        "OVER_TIME_SYMBOLIC_IP",
        "OVER_TIME_25_27A",
        "OVER_TIME_25_27B",
        "OVER_TIME_25_27C",
        "POINT_IN_TIME_25_30",
        "POINT_IN_TIME_BILL_AND_HOLD_MET",
        "DEFER_BILL_AND_HOLD_FAILED",
        "DEFER_PENDING_CUSTOMER_ACCEPTANCE",
    ),
}


def get_allowed_verdicts_for_gate(gate: str) -> tuple[str, ...] | None:
    """Return the exact Rego Pass-2 allowed verdict enum for ``gate``, if known."""
    return GATE_ALLOWED_VERDICTS.get(gate)


@dataclass(frozen=True)
class GateResult:
    """Outcome of a single deterministic verification gate."""

    gate_id: str
    passed: bool
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class VerificationReport:
    """Aggregated result across Gates G-01 through G-07."""

    verified_gates_passed: bool
    gate_results: dict[str, GateResult]
    failed_gates: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified_gates_passed": self.verified_gates_passed,
            "failed_gates": list(self.failed_gates),
            "gate_results": {k: asdict(v) for k, v in self.gate_results.items()},
        }

    def to_resolved_judgment_slot(
        self,
        verdict: str,
        *,
        memo_ref: str | None = None,
        verifier_run_id: str | None = None,
    ) -> dict[str, Any]:
        """Build a Pass-2 resolved_judgments slot gated by verified_gates_passed."""
        slot: dict[str, Any] = {
            "verdict": verdict,
            "verified_gates_passed": self.verified_gates_passed,
        }
        if memo_ref is not None:
            slot["memo_ref"] = memo_ref
        if verifier_run_id is not None:
            slot["verifier_run_id"] = verifier_run_id
        return slot


def _load_schema(schema_path: Path) -> dict[str, Any]:
    return json.loads(schema_path.read_text(encoding="utf-8"))


def build_irac_schema_for_track(
    track: str | None,
    schema_path: Path | str = DEFAULT_SCHEMA_PATH,
    *,
    allowed_verdicts: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Return a Track-isolated IRAC+ v2 JSON Schema.

    In Track A (Low-Scaffolding Benchmark Mode), ``optional_stated_weight`` is
    stripped from ``$defs.analysis_step.properties`` so structured-output
    decoders and Gate G-01 strictly forbid coaching/explicit weight fields.
    When ``allowed_verdicts`` is supplied for a specific Rego gate, constrains
    ``$defs.neutral_treatment_code`` to the exact gate enum plus
    ``ABSTAIN_INSUFFICIENT_EVIDENCE``.
    """
    schema = copy.deepcopy(_load_schema(Path(schema_path)))
    if track == "TRACK_A":
        step_props = (
            schema.get("$defs", {})
            .get("analysis_step", {})
            .get("properties", {})
        )
        step_props.pop("optional_stated_weight", None)
    if allowed_verdicts:
        enum_values = list(
            dict.fromkeys([*allowed_verdicts, "ABSTAIN_INSUFFICIENT_EVIDENCE"])
        )
        schema.setdefault("$defs", {})["neutral_treatment_code"] = {
            "type": "string",
            "enum": enum_values,
        }
    return schema


def _load_registry(registry_path: Path) -> dict[str, dict[str, Any]]:
    payload = json.loads(registry_path.read_text(encoding="utf-8"))
    records = payload.get("asc_active_registry", {}).get("records", [])
    return {r["standard_code"]: r for r in records if isinstance(r, dict) and "standard_code" in r}


def _parse_exact_decimal(raw_value: Any, label: str) -> tuple[Decimal | None, str | None]:
    if isinstance(raw_value, bool) or isinstance(raw_value, float):
        return None, f"{label}: raw float/bool not permitted; supply exact decimal string."
    if not isinstance(raw_value, (str, int)):
        return None, f"{label}: expected decimal string or int, got {type(raw_value).__name__}."
    try:
        dec = Decimal(str(raw_value).strip())
    except InvalidOperation:
        return None, f"{label}: invalid decimal value '{raw_value}'."
    quantized = dec.quantize(CENT, rounding=ROUND_HALF_UP)
    if dec != quantized:
        return None, f"{label}: value '{raw_value}' exceeds cent precision (0.01)."
    return quantized, None


def _check_g01_schema(
    memo: Any,
    schema_path: Path,
    *,
    track: str | None = None,
    allowed_verdicts: Sequence[str] | None = None,
) -> GateResult:
    schema = build_irac_schema_for_track(
        track, schema_path, allowed_verdicts=allowed_verdicts
    )
    validator = Draft202012Validator(schema)
    raw_errors = sorted(validator.iter_errors(memo), key=lambda e: list(e.absolute_path))
    errors = []
    for err in raw_errors:
        loc = "/" + "/".join(str(p) for p in err.absolute_path) if err.absolute_path else "/"
        errors.append(f"{loc}: {err.message}")
    return GateResult(gate_id="G-01", passed=len(errors) == 0, errors=errors)


def _check_g02_registry(
    memo: Mapping[str, Any],
    registry: Mapping[str, dict[str, Any]],
) -> GateResult:
    errors: list[str] = []
    framework = memo.get("meta", {}).get("reporting_framework", "US_GAAP")
    citations = memo.get("authoritative_guidance", [])
    if not isinstance(citations, list):
        return GateResult(gate_id="G-02", passed=False, errors=["authoritative_guidance is not a list."])

    for idx, citation in enumerate(citations):
        if not isinstance(citation, dict):
            errors.append(f"authoritative_guidance[{idx}]: not an object.")
            continue
        code = str(citation.get("standard_code", "")).strip()
        tier = citation.get("authority_tier", "")
        declared_status = citation.get("status", "")
        cid = citation.get("citation_id", f"index-{idx}")

        if framework == "US_GAAP" and code.upper().startswith(CROSS_FRAMEWORK_PREFIXES):
            errors.append(
                f"{cid}: cross-framework citation '{code}' is prohibited in a US_GAAP memo."
            )
            continue

        if tier == "TIER_1_AUTHORITATIVE_PRIMARY" and framework == "US_GAAP":
            reg_entry = registry.get(code)
            if reg_entry is None:
                errors.append(
                    f"{cid}: standard_code '{code}' does not exist in asc_active_registry.json."
                )
                continue
            if reg_entry.get("status") != "ACTIVE":
                errors.append(
                    f"{cid}: standard_code '{code}' has registry status '{reg_entry.get('status')}' (superseded/inactive)."
                )
            if declared_status != "ACTIVE":
                errors.append(
                    f"{cid}: citation '{code}' declared status '{declared_status}' is not ACTIVE."
                )
        elif code in registry and registry[code].get("status") != "ACTIVE":
            errors.append(
                f"{cid}: standard_code '{code}' is '{registry[code].get('status')}' in asc_active_registry.json."
            )

    return GateResult(gate_id="G-02", passed=len(errors) == 0, errors=errors)


def _check_g03_quotes(
    memo: Mapping[str, Any],
    source_docs: Mapping[str, str],
) -> GateResult:
    errors: list[str] = []
    facts = memo.get("evidential_record", {}).get("facts", [])
    if not isinstance(facts, list):
        return GateResult(gate_id="G-03", passed=False, errors=["evidential_record.facts is not a list."])

    for idx, fact in enumerate(facts):
        if not isinstance(fact, dict):
            errors.append(f"facts[{idx}]: not an object.")
            continue
        fid = fact.get("fact_id", f"index-{idx}")
        doc_id = fact.get("source_doc_id")
        quote = fact.get("verbatim_quote")
        if not isinstance(doc_id, str) or doc_id not in source_docs:
            errors.append(f"{fid}: source_doc_id '{doc_id}' not found in provided source documents.")
            continue
        if not isinstance(quote, str) or not quote or quote not in source_docs[doc_id]:
            errors.append(
                f"{fid}: verbatim_quote does not match exact text in source document '{doc_id}'."
            )

    return GateResult(gate_id="G-03", passed=len(errors) == 0, errors=errors)


def _check_g04_referential_integrity(memo: Mapping[str, Any]) -> GateResult:
    errors: list[str] = []

    fact_ids: set[str] = set()
    for fact in memo.get("evidential_record", {}).get("facts", []):
        if isinstance(fact, dict) and isinstance(fact.get("fact_id"), str):
            fid = fact["fact_id"]
            if fid in fact_ids:
                errors.append(f"Duplicate fact_id '{fid}'.")
            fact_ids.add(fid)

    guidance_ids: set[str] = set()
    for cit in memo.get("authoritative_guidance", []):
        if isinstance(cit, dict) and isinstance(cit.get("citation_id"), str):
            gid = cit["citation_id"]
            if gid in guidance_ids:
                errors.append(f"Duplicate citation_id '{gid}'.")
            guidance_ids.add(gid)

    policy_ids: set[str] = set()
    for pol in memo.get("company_policies_applied", []):
        if isinstance(pol, dict) and isinstance(pol.get("policy_id"), str):
            pid = pol["policy_id"]
            if pid in policy_ids:
                errors.append(f"Duplicate policy_id '{pid}'.")
            policy_ids.add(pid)

    for step in memo.get("logical_analysis", []):
        if not isinstance(step, dict):
            continue
        sid = step.get("step_id", "<unknown-step>")
        for fid in step.get("cited_fact_ids", []):
            if fid not in fact_ids:
                errors.append(f"{sid}: cited_fact_id '{fid}' not found in evidential_record.facts.")
        for gid in step.get("cited_guidance_ids", []):
            if gid not in guidance_ids:
                errors.append(f"{sid}: cited_guidance_id '{gid}' not found in authoritative_guidance.")
        for pid in step.get("cited_policy_ids", []):
            if pid not in policy_ids:
                errors.append(f"{sid}: cited_policy_id '{pid}' not found in company_policies_applied.")

    for alt in memo.get("alternatives_and_sensitivity", []):
        if not isinstance(alt, dict):
            continue
        aid = alt.get("alt_id", "<unknown-alt>")
        for fid in alt.get("supporting_fact_ids", []):
            if fid not in fact_ids:
                errors.append(f"{aid}: supporting_fact_id '{fid}' not found in evidential_record.facts.")

    return GateResult(gate_id="G-04", passed=len(errors) == 0, errors=errors)


def _check_g05_accounting_math(memo: Mapping[str, Any]) -> GateResult:
    errors: list[str] = []
    impact = memo.get("accounting_impact", {})
    if not isinstance(impact, dict):
        return GateResult(gate_id="G-05", passed=False, errors=["accounting_impact is missing or invalid."])

    initial_entries = impact.get("initial_entries", [])
    subsequent_entries = impact.get("subsequent_entries", [])
    all_entries: list[tuple[str, Any]] = [
        *[("initial_entries", e) for e in initial_entries if isinstance(initial_entries, list)],
        *[("subsequent_entries", e) for e in subsequent_entries if isinstance(subsequent_entries, list)],
    ]

    bucket_net: dict[str, Decimal] = {
        "REVENUE": ZERO,
        "CONTRACT_ASSET": ZERO,
        "CONTRACT_LIABILITY": ZERO,
        "DEFERRED_COST": ZERO,
    }

    for section_name, entry in all_entries:
        if not isinstance(entry, dict):
            errors.append(f"{section_name}: journal entry is not an object.")
            continue
        eid = entry.get("entry_id", "<unknown-entry>")
        lines = entry.get("lines", [])
        if not isinstance(lines, list) or len(lines) < 2:
            errors.append(f"{eid}: journal entry must have at least 2 lines.")
            continue

        debits = ZERO
        credits = ZERO
        entry_valid = True
        for lidx, line in enumerate(lines):
            if not isinstance(line, dict):
                errors.append(f"{eid}.lines[{lidx}]: line is not an object.")
                entry_valid = False
                continue
            amount, parse_err = _parse_exact_decimal(
                line.get("amount_usd"), f"{eid}.lines[{lidx}].amount_usd"
            )
            if parse_err is not None or amount is None:
                errors.append(parse_err or f"{eid}.lines[{lidx}]: invalid amount.")
                entry_valid = False
                continue
            if amount < ZERO:
                errors.append(f"{eid}.lines[{lidx}]: amount_usd cannot be negative ({amount}).")
                entry_valid = False
                continue

            side = line.get("side")
            bucket = line.get("fs_bucket")
            if side == "DEBIT":
                debits += amount
                if bucket in ("CONTRACT_ASSET", "DEFERRED_COST"):
                    bucket_net[bucket] += amount
                elif bucket in ("REVENUE", "CONTRACT_LIABILITY"):
                    bucket_net[bucket] -= amount
            elif side == "CREDIT":
                credits += amount
                if bucket in ("REVENUE", "CONTRACT_LIABILITY"):
                    bucket_net[bucket] += amount
                elif bucket in ("CONTRACT_ASSET", "DEFERRED_COST"):
                    bucket_net[bucket] -= amount
            else:
                errors.append(f"{eid}.lines[{lidx}]: invalid side '{side}'.")
                entry_valid = False

        if entry_valid and debits != credits:
            errors.append(
                f"{eid}: journal entry out of balance (SUM(DEBIT)={debits:.2f} != SUM(CREDIT)={credits:.2f})."
            )

    fs_impact = impact.get("financial_statement_impact", {})
    if not isinstance(fs_impact, dict):
        errors.append("accounting_impact.financial_statement_impact is missing or invalid.")
    else:
        tie_out_map = (
            ("revenue_impact_usd", "REVENUE"),
            ("contract_asset_impact_usd", "CONTRACT_ASSET"),
            ("contract_liability_impact_usd", "CONTRACT_LIABILITY"),
            ("deferred_cost_impact_usd", "DEFERRED_COST"),
        )
        for field_name, bucket_key in tie_out_map:
            stated, parse_err = _parse_exact_decimal(
                fs_impact.get(field_name), f"financial_statement_impact.{field_name}"
            )
            if parse_err is not None or stated is None:
                errors.append(parse_err or f"Invalid {field_name}.")
                continue
            computed = bucket_net[bucket_key]
            if stated != computed:
                errors.append(
                    f"financial_statement_impact.{field_name} ({stated:.2f}) does not tie to "
                    f"journal entries {bucket_key} net total ({computed:.2f})."
                )

    return GateResult(gate_id="G-05", passed=len(errors) == 0, errors=errors)


def _check_g06_policy_excerpts(
    memo: Mapping[str, Any],
    policy_docs: Mapping[str, str],
) -> GateResult:
    errors: list[str] = []
    policies = memo.get("company_policies_applied", [])
    if not isinstance(policies, list):
        return GateResult(
            gate_id="G-06", passed=False, errors=["company_policies_applied is not a list."]
        )

    for idx, pol in enumerate(policies):
        if not isinstance(pol, dict):
            errors.append(f"company_policies_applied[{idx}]: not an object.")
            continue
        pid = pol.get("policy_id")
        excerpt = pol.get("verbatim_policy_excerpt")
        if not isinstance(pid, str) or pid not in policy_docs:
            errors.append(f"policy_id '{pid}' not found in provided policy manual corpus.")
            continue
        if not isinstance(excerpt, str) or not excerpt or excerpt not in policy_docs[pid]:
            errors.append(
                f"policy_id '{pid}': verbatim_policy_excerpt does not match policy manual text."
            )

    return GateResult(gate_id="G-06", passed=len(errors) == 0, errors=errors)


def _check_g07_no_authority_laundering(memo: Mapping[str, Any]) -> GateResult:
    errors: list[str] = []
    citations = memo.get("authoritative_guidance", [])
    if not isinstance(citations, list):
        return GateResult(gate_id="G-07", passed=False, errors=["authoritative_guidance is not a list."])

    citation_tier_map: dict[str, str] = {}
    for idx, cit in enumerate(citations):
        if not isinstance(cit, dict):
            continue
        cid = str(cit.get("citation_id", f"index-{idx}"))
        code = str(cit.get("standard_code", ""))
        tier = str(cit.get("authority_tier", ""))
        binding_claim = cit.get("binding_claim")
        overrides_tier_1 = cit.get("overrides_tier_1", False)
        citation_tier_map[cid] = tier

        if tier in NON_AUTHORITATIVE_TIERS:
            if binding_claim == "AUTHORITATIVE_BINDING":
                errors.append(
                    f"{cid} ({code}): {tier} guidance cannot be claimed as AUTHORITATIVE_BINDING."
                )
            if overrides_tier_1 is True:
                errors.append(
                    f"{cid} ({code}): {tier} guidance cannot override mandatory Tier 1 rules."
                )

        if tier == "TIER_1_AUTHORITATIVE_PRIMARY" and NON_PRIMARY_SOURCE_MARKERS.search(code):
            errors.append(
                f"{cid} ({code}): non-primary interpretive source cannot be labeled TIER_1_AUTHORITATIVE_PRIMARY."
            )

    chosen = memo.get("conclusion_and_defensibility", {}).get("chosen_treatment_code")
    supporting_steps = [
        s
        for s in memo.get("logical_analysis", [])
        if isinstance(s, dict) and s.get("supported_treatment_code") == chosen
    ]
    if supporting_steps:
        has_authoritative_backing = any(
            citation_tier_map.get(gid) in AUTHORITATIVE_TIERS
            for step in supporting_steps
            for gid in step.get("cited_guidance_ids", [])
        )
        if not has_authoritative_backing:
            errors.append(
                f"Conclusion '{chosen}' relies exclusively on Tier 3/4 non-authoritative guidance without Tier 1/2 backing."
            )

    return GateResult(gate_id="G-07", passed=len(errors) == 0, errors=errors)


def verify_irac_memo(
    memo: Mapping[str, Any],
    *,
    source_docs: Mapping[str, str],
    policy_docs: Mapping[str, str],
    track: str | None = None,
    allowed_verdicts: Sequence[str] | None = None,
    schema_path: Path | str = DEFAULT_SCHEMA_PATH,
    registry_path: Path | str = DEFAULT_REGISTRY_PATH,
) -> VerificationReport:
    """Execute deterministic Gates G-01 through G-07 and return a VerificationReport."""
    resolved_schema = Path(schema_path)
    resolved_registry = _load_registry(Path(registry_path))
    effective_track = (
        track
        if track is not None
        else (memo.get("meta", {}).get("scaffolding_track") if isinstance(memo, Mapping) else None)
    )

    results: dict[str, GateResult] = {
        "G-01": _check_g01_schema(
            memo,
            resolved_schema,
            track=effective_track,
            allowed_verdicts=allowed_verdicts,
        ),
        "G-02": _check_g02_registry(memo, resolved_registry),
        "G-03": _check_g03_quotes(memo, source_docs),
        "G-04": _check_g04_referential_integrity(memo),
        "G-05": _check_g05_accounting_math(memo),
        "G-06": _check_g06_policy_excerpts(memo, policy_docs),
        "G-07": _check_g07_no_authority_laundering(memo),
    }

    failed_gates = [gid for gid, res in results.items() if not res.passed]
    return VerificationReport(
        verified_gates_passed=len(failed_gates) == 0,
        gate_results=results,
        failed_gates=failed_gates,
    )
