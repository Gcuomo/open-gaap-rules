"""Exact decimal.Decimal financial math engine for ASC 842 Lessee Accounting (Wave 1).

All monetary and ratio arithmetic strictly uses ``decimal.Decimal`` initialized
from strings, integers, or Decimal instances—raw floats and booleans are rejected.
Currency outputs use explicit ``ROUND_HALF_UP`` quantization to cents and ratio
outputs quantize to 4 decimal places.
"""

from __future__ import annotations

import copy
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Mapping, Union

DecimalInput = Union[Decimal, str, int]

CENT = Decimal("0.01")
RATE_PREC = Decimal("0.0001")
ZERO = Decimal("0.00")
ONE = Decimal("1")


def _to_decimal(value: DecimalInput, label: str) -> Decimal:
    """Convert str/int/Decimal to Decimal; strictly reject float and bool."""
    if isinstance(value, bool) or isinstance(value, float):
        raise TypeError(
            f"{label}: raw {type(value).__name__} is prohibited; pass str, int, or Decimal."
        )
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"{label}: non-finite Decimal '{value}'.")
        return value
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{label}: empty string is not a valid Decimal.")
        try:
            dec = Decimal(stripped)
        except InvalidOperation as exc:
            raise ValueError(f"{label}: invalid Decimal string '{value}'.") from exc
        if not dec.is_finite():
            raise ValueError(f"{label}: non-finite Decimal '{value}'.")
        return dec
    raise TypeError(f"{label}: unsupported type {type(value).__name__}.")


def _to_cents(value: DecimalInput, label: str) -> Decimal:
    dec = _to_decimal(value, label)
    return dec.quantize(CENT, rounding=ROUND_HALF_UP)


def _tri_state(val: Any) -> str:
    if val is True:
        return "YES"
    if val is False:
        return "NO"
    if isinstance(val, str) and val in {"YES", "NO", "UNCLEAR"}:
        return val
    return "UNCLEAR"


def compute_pv_lease_payments(
    periodic_payment: DecimalInput,
    periods: int,
    annual_rate_pct: DecimalInput,
    periods_per_year: int = 12,
    payment_timing: str = "ARREARS",
    end_lump_sum: DecimalInput = "0",
) -> Decimal:
    """Compute present value of fixed lease payments plus optional end-of-term lump sum.

    ``annual_rate_pct`` is expressed as a decimal rate (e.g. ``"0.06"`` for 6% APR).
    Supports ``"ARREARS"`` (ordinary annuity) and ``"ADVANCE"`` (annuity due).
    """
    if isinstance(periods, bool) or not isinstance(periods, int) or periods < 0:
        raise ValueError("periods must be a non-negative integer.")
    if isinstance(periods_per_year, bool) or not isinstance(periods_per_year, int) or periods_per_year <= 0:
        raise ValueError("periods_per_year must be a positive integer.")
    if payment_timing not in {"ARREARS", "ADVANCE"}:
        raise ValueError(f"Unsupported payment_timing '{payment_timing}'.")

    pmt = _to_decimal(periodic_payment, "periodic_payment")
    rate = _to_decimal(annual_rate_pct, "annual_rate_pct")
    lump = _to_decimal(end_lump_sum, "end_lump_sum")

    if pmt < 0:
        raise ValueError("periodic_payment cannot be negative.")
    if rate < 0:
        raise ValueError("annual_rate_pct cannot be negative.")
    if lump < 0:
        raise ValueError("end_lump_sum cannot be negative.")

    if periods == 0:
        return lump.quantize(CENT, rounding=ROUND_HALF_UP)

    periodic_rate = rate / Decimal(periods_per_year)
    if periodic_rate == 0:
        total = pmt * Decimal(periods) + lump
        return total.quantize(CENT, rounding=ROUND_HALF_UP)

    one_plus_r = ONE + periodic_rate
    discount_factor_n = one_plus_r ** periods
    annuity_factor = (ONE - (ONE / discount_factor_n)) / periodic_rate
    if payment_timing == "ADVANCE":
        annuity_factor *= one_plus_r

    pv_periodic = pmt * annuity_factor
    pv_lump = lump / discount_factor_n
    return (pv_periodic + pv_lump).quantize(CENT, rounding=ROUND_HALF_UP)


def compute_pv_to_fair_value_ratio(
    pv_lease_payments: DecimalInput,
    asset_fair_value: DecimalInput,
) -> Decimal:
    """Compute PV of lease payments divided by underlying asset fair value (4dp)."""
    pv = _to_decimal(pv_lease_payments, "pv_lease_payments")
    fv = _to_decimal(asset_fair_value, "asset_fair_value")
    if pv < 0:
        raise ValueError("pv_lease_payments cannot be negative.")
    if fv <= 0:
        raise ValueError("asset_fair_value must be strictly positive.")
    return (pv / fv).quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_term_to_economic_life_ratio(
    lease_term_months: DecimalInput,
    remaining_economic_life_months: DecimalInput,
) -> Decimal:
    """Compute lease term divided by remaining economic life (4dp)."""
    term = _to_decimal(lease_term_months, "lease_term_months")
    rem_life = _to_decimal(remaining_economic_life_months, "remaining_economic_life_months")
    if term < 0:
        raise ValueError("lease_term_months cannot be negative.")
    if rem_life <= 0:
        raise ValueError("remaining_economic_life_months must be strictly positive.")
    return (term / rem_life).quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_remaining_life_at_commencement_ratio(
    remaining_economic_life_months: DecimalInput,
    total_economic_life_months: DecimalInput,
) -> Decimal:
    """Compute remaining economic life at commencement divided by total economic life (4dp)."""
    rem_life = _to_decimal(remaining_economic_life_months, "remaining_economic_life_months")
    total_life = _to_decimal(total_economic_life_months, "total_economic_life_months")
    if rem_life <= 0:
        raise ValueError("remaining_economic_life_months must be strictly positive.")
    if total_life <= 0:
        raise ValueError("total_economic_life_months must be strictly positive.")
    if rem_life > total_life:
        raise ValueError("remaining_economic_life_months cannot exceed total_economic_life_months.")
    return (rem_life / total_life).quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_relative_standalone_allocation(
    total_consideration: DecimalInput,
    lease_standalone_price: DecimalInput,
    nonlease_standalone_price: DecimalInput,
) -> tuple[Decimal, Decimal]:
    """Allocate total consideration between lease and non-lease components on relative standalone prices.

    Returns ``(allocated_lease_usd, allocated_nonlease_usd)`` guaranteed to sum exactly
    to ``total_consideration`` to the cent.
    """
    total = _to_cents(total_consideration, "total_consideration")
    lease_sp = _to_decimal(lease_standalone_price, "lease_standalone_price")
    nonlease_sp = _to_decimal(nonlease_standalone_price, "nonlease_standalone_price")

    if total < 0:
        raise ValueError("total_consideration cannot be negative.")
    if lease_sp < 0 or nonlease_sp < 0:
        raise ValueError("Standalone prices cannot be negative.")
    denom = lease_sp + nonlease_sp
    if denom <= 0:
        raise ValueError("Sum of standalone prices must be strictly positive.")

    allocated_lease = (total * lease_sp / denom).quantize(CENT, rounding=ROUND_HALF_UP)
    allocated_nonlease = (total - allocated_lease).quantize(CENT, rounding=ROUND_HALF_UP)
    return allocated_lease, allocated_nonlease


def compute_initial_rou_and_liability(
    pv_lease_payments: DecimalInput,
    prepaid_payments: DecimalInput = "0",
    initial_direct_costs: DecimalInput = "0",
    lease_incentives: DecimalInput = "0",
) -> tuple[Decimal, Decimal]:
    """Compute initial lessee lease liability and ROU asset (ASC 842-20-30-1 / 30-5).

    Returns ``(initial_lease_liability_usd, initial_rou_asset_usd)``.
    """
    pv = _to_cents(pv_lease_payments, "pv_lease_payments")
    prepaid = _to_cents(prepaid_payments, "prepaid_payments")
    idc = _to_cents(initial_direct_costs, "initial_direct_costs")
    incentives = _to_cents(lease_incentives, "lease_incentives")

    if pv < 0 or prepaid < 0 or idc < 0 or incentives < 0:
        raise ValueError("Lease measurement components cannot be negative.")

    lease_liability = pv
    rou_asset = (pv + prepaid + idc - incentives).quantize(CENT, rounding=ROUND_HALF_UP)
    if rou_asset < ZERO:
        raise ValueError("Computed initial ROU asset cannot be negative.")
    return lease_liability, rou_asset


def compute_lessor_net_investment_and_day1_pnl(
    pv_lease_payments: DecimalInput,
    unguaranteed_residual_fv: DecimalInput,
    carrying_amount: DecimalInput,
    annual_rate_pct: DecimalInput = "0",
    lease_term_months: int = 0,
    lessor_initial_direct_costs: DecimalInput = "0",
) -> dict[str, Decimal | bool]:
    """Compute lessor net investment in the lease and Day-1 selling profit/loss (ASC 842-30-30-1, ASU 2021-05)."""
    if isinstance(lease_term_months, bool) or not isinstance(lease_term_months, int) or lease_term_months < 0:
        raise ValueError("lease_term_months must be a non-negative integer.")

    pv_pmt = _to_cents(pv_lease_payments, "pv_lease_payments")
    ungrv = _to_cents(unguaranteed_residual_fv, "unguaranteed_residual_fv")
    carrying = _to_cents(carrying_amount, "carrying_amount")
    rate = _to_decimal(annual_rate_pct, "annual_rate_pct")
    idc = _to_cents(lessor_initial_direct_costs, "lessor_initial_direct_costs")

    if pv_pmt < 0 or ungrv < 0 or carrying < 0 or rate < 0 or idc < 0:
        raise ValueError("Lessor measurement inputs cannot be negative.")

    if rate > 0 and lease_term_months > 0 and ungrv > 0:
        monthly_rate = rate / Decimal(12)
        pv_ungrv = (ungrv / ((ONE + monthly_rate) ** lease_term_months)).quantize(
            CENT, rounding=ROUND_HALF_UP
        )
    else:
        pv_ungrv = ungrv

    net_investment = (pv_pmt + pv_ungrv).quantize(CENT, rounding=ROUND_HALF_UP)
    day1_pnl = (net_investment - carrying - idc).quantize(CENT, rounding=ROUND_HALF_UP)
    return {
        "pv_unguaranteed_residual_usd": pv_ungrv,
        "net_investment_in_lease_usd": net_investment,
        "day1_selling_profit_loss_usd": day1_pnl,
        "would_recognize_day1_selling_loss": day1_pnl < ZERO,
    }


def compute_land_lease_to_improvements_life_ratio(
    land_lease_months: DecimalInput,
    improvements_life_months: DecimalInput,
) -> Decimal:
    """Compute pre-build land lease/sublease term divided by improvements economic life (ASC 842-40-55-5(d)/(e))."""
    land_m = _to_decimal(land_lease_months, "land_lease_months")
    imp_m = _to_decimal(improvements_life_months, "improvements_life_months")
    if land_m < 0:
        raise ValueError("land_lease_months cannot be negative.")
    if imp_m <= 0:
        raise ValueError("improvements_life_months must be strictly positive.")
    return (land_m / imp_m).quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_bts_reconfiguration_ratio(
    reconfig_cost_usd: DecimalInput,
    completed_asset_fv_usd: DecimalInput,
) -> Decimal:
    """Compute reconfiguration cost divided by completed build-to-suit asset fair value (ASC 842-40-55-5(b))."""
    reconfig = _to_decimal(reconfig_cost_usd, "reconfig_cost_usd")
    fv = _to_decimal(completed_asset_fv_usd, "completed_asset_fv_usd")
    if reconfig < 0:
        raise ValueError("reconfig_cost_usd cannot be negative.")
    if fv <= 0:
        raise ValueError("completed_asset_fv_usd must be strictly positive.")
    return (reconfig / fv).quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_slb_off_market_adjustment(
    sale_price_usd: DecimalInput,
    asset_fv_usd: DecimalInput,
) -> tuple[Decimal, Decimal]:
    """Compute ASC 842-40-30-2 sale-leaseback off-market adjustments.

    Returns ``(prepaid_rent_usd, additional_financing_usd)``.
    """
    sale_price = _to_cents(sale_price_usd, "sale_price_usd")
    asset_fv = _to_cents(asset_fv_usd, "asset_fv_usd")
    if sale_price < 0 or asset_fv < 0:
        raise ValueError("sale_price_usd and asset_fv_usd cannot be negative.")
    if sale_price < asset_fv:
        return (asset_fv - sale_price).quantize(CENT, rounding=ROUND_HALF_UP), ZERO
    if sale_price > asset_fv:
        return ZERO, (sale_price - asset_fv).quantize(CENT, rounding=ROUND_HALF_UP)
    return ZERO, ZERO


def compute_partial_termination_gain_loss(
    pre_rou_usd: DecimalInput,
    pre_liab_usd: DecimalInput,
    scope_reduction_ratio_pct: DecimalInput,
    post_liab_usd: DecimalInput,
    method: str = "PROPORTIONAL_REDUCTION",
) -> tuple[Decimal, Decimal]:
    """Compute partial lease termination ROU reduction and gain/loss (ASC 842-10-25-13).

    Returns ``(rou_reduction_usd, gain_loss_usd)`` where positive ``gain_loss_usd`` is a gain.
    """
    if method not in {"PROPORTIONAL_REDUCTION", "REMEASUREMENT_ADJUSTMENT"}:
        raise ValueError(f"Unsupported partial termination method '{method}'.")

    pre_rou = _to_cents(pre_rou_usd, "pre_rou_usd")
    pre_liab = _to_cents(pre_liab_usd, "pre_liab_usd")
    ratio = _to_decimal(scope_reduction_ratio_pct, "scope_reduction_ratio_pct")
    post_liab = _to_cents(post_liab_usd, "post_liab_usd")

    if pre_rou < 0 or pre_liab < 0 or post_liab < 0:
        raise ValueError("Balance amounts cannot be negative.")
    if ratio < ZERO or ratio > ONE:
        raise ValueError("scope_reduction_ratio_pct must lie in [0, 1].")

    liab_reduction = (pre_liab - post_liab).quantize(CENT, rounding=ROUND_HALF_UP)
    if method == "PROPORTIONAL_REDUCTION":
        rou_reduction = (pre_rou * ratio).quantize(CENT, rounding=ROUND_HALF_UP)
    else:
        liab_ratio = (liab_reduction / pre_liab) if pre_liab > ZERO else ZERO
        rou_reduction = (pre_rou * liab_ratio).quantize(CENT, rounding=ROUND_HALF_UP)

    gain_loss = (liab_reduction - rou_reduction).quantize(CENT, rounding=ROUND_HALF_UP)
    return rou_reduction, gain_loss


def populate_asc842_computed_fields(
    input_payload: Mapping[str, Any],
    shared_context: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Populate deterministic ``computed.*`` metrics on an ASC 842 payload and emit ``DECIMAL_CALC`` steps.

    Converts JSON numeric fields via ``str(...)`` prior to invoking strict ``Decimal`` math.
    Does not mutate ``input_payload``.
    """
    enriched = copy.deepcopy(dict(input_payload))
    facts = enriched.get("facts", {})
    computed = enriched.setdefault("computed", {})
    rj = enriched.get("resolved_judgments", {})
    calc_steps: list[dict[str, Any]] = []

    def _add_calc(
        *,
        node_id: str,
        fn_name: str,
        inputs: dict[str, str],
        output: Decimal,
    ) -> None:
        calc_steps.append(
            {
                "step_id": f"CALC-{len(calc_steps) + 1:03d}",
                "step_kind": "DECIMAL_CALC",
                "node_id": node_id,
                "function_name": fn_name,
                "decimal_inputs": inputs,
                "decimal_output": str(output),
            }
        )

    components = facts.get("components", {})
    term_and_rate = facts.get("term_and_rate", {})
    classification = facts.get("classification", {})
    measurement = facts.get("measurement", {})

    # Determine PBE status from shared_context first, falling back to entity_type
    sc = shared_context if shared_context is not None else enriched.get("shared_context")
    entity_is_pbe = "YES"
    if isinstance(sc, Mapping) and isinstance(sc.get("entity"), Mapping):
        entity_is_pbe = str(sc["entity"].get("entity_is_pbe", "YES"))
    elif enriched.get("entity_type") == "NON_PBE":
        entity_is_pbe = "NO"

    # 1. Component separation / relative standalone allocation (ASC842-G002)
    combine_flag = _tri_state(components.get("elects_combine_nonlease_components_this_deal"))
    total_consid = components.get("total_contract_consideration_usd")
    lease_sp = components.get("lease_component_standalone_price_usd")
    nonlease_sp = components.get("nonlease_component_standalone_price_usd")
    rj_comp = rj.get("asc842_components", {})
    if isinstance(rj_comp, Mapping) and rj_comp.get("verified_gates_passed") is True:
        if rj_comp.get("verdict") == "COMBINE_LEASE_AND_NONLEASE":
            combine_flag = "YES"
        elif rj_comp.get("verdict") == "SEPARATE_AND_ALLOCATE":
            combine_flag = "NO"

    if total_consid is not None:
        if combine_flag == "YES":
            alloc_lease = _to_cents(str(total_consid), "total_contract_consideration_usd")
            computed["allocated_lease_consideration_usd"] = float(alloc_lease)
            computed["allocated_nonlease_consideration_usd"] = 0.0
            _add_calc(
                node_id="ASC842-G002",
                fn_name="combine_lease_and_nonlease_consideration",
                inputs={"total_contract_consideration_usd": str(total_consid)},
                output=alloc_lease,
            )
        elif lease_sp is not None and nonlease_sp is not None and (
            Decimal(str(lease_sp)) + Decimal(str(nonlease_sp)) > 0
        ):
            alloc_lease, alloc_nonlease = compute_relative_standalone_allocation(
                str(total_consid),
                str(lease_sp),
                str(nonlease_sp),
            )
            computed["allocated_lease_consideration_usd"] = float(alloc_lease)
            computed["allocated_nonlease_consideration_usd"] = float(alloc_nonlease)
            _add_calc(
                node_id="ASC842-G002",
                fn_name="compute_relative_standalone_allocation",
                inputs={
                    "total_consideration": str(total_consid),
                    "lease_standalone_price": str(lease_sp),
                    "nonlease_standalone_price": str(nonlease_sp),
                },
                output=alloc_lease,
            )

    # 2. Effective lease term (ASC842-G003)
    noncancelable = term_and_rate.get("noncancelable_term_months")
    renewal_months = term_and_rate.get("renewal_option_months", 0) or 0
    renewal_rc = _tri_state(term_and_rate.get("renewal_option_reasonably_certain"))
    term_opt_months = term_and_rate.get("termination_option_months")
    term_opt_rc = _tri_state(term_and_rate.get("termination_option_reasonably_certain"))

    rj_term = rj.get("asc842_lease_term", {})
    if isinstance(rj_term, Mapping) and rj_term.get("verified_gates_passed") is True:
        v = rj_term.get("verdict")
        if v == "INCLUDE_RENEWAL_OPTION":
            renewal_rc = "YES"
            term_opt_rc = "NO"
        elif v == "EXCLUDE_RENEWAL_OPTION":
            renewal_rc = "NO"
            term_opt_rc = "NO"
        elif v == "EXERCISE_TERMINATION_OPTION":
            renewal_rc = "NO"
            term_opt_rc = "YES"

    effective_term: int | None = None
    if isinstance(noncancelable, int) and not isinstance(noncancelable, bool):
        if renewal_rc == "YES":
            effective_term = noncancelable + int(renewal_months)
        elif term_opt_rc == "YES" and isinstance(term_opt_months, int) and not isinstance(term_opt_months, bool):
            effective_term = int(term_opt_months)
        elif renewal_rc == "NO" and term_opt_rc == "NO":
            effective_term = noncancelable
        elif renewal_months == 0 and term_opt_months is None:
            effective_term = noncancelable

    if effective_term is not None:
        computed["effective_lease_term_months"] = effective_term

    # 3. Option compulsion cost ratio (Layer 0 telemetry for ASC842-G003)
    lhi_unamort = term_and_rate.get("unamortized_leasehold_improvement_usd_at_option_date")
    reloc_cost = term_and_rate.get("estimated_relocation_and_downtime_cost_usd")
    term_penalty = term_and_rate.get("termination_penalty_usd")
    fixed_pmt = term_and_rate.get("periodic_fixed_payment_usd")
    in_subst_pmt = term_and_rate.get("in_substance_fixed_payment_usd") or 0
    index_pmt = term_and_rate.get("index_or_rate_variable_payment_usd") or 0
    ppy = term_and_rate.get("payments_per_year", 12) or 12

    total_periodic_pmt: Decimal | None = None
    if fixed_pmt is not None:
        total_periodic_pmt = (
            _to_decimal(str(fixed_pmt), "periodic_fixed_payment_usd")
            + _to_decimal(str(in_subst_pmt), "in_substance_fixed_payment_usd")
            + _to_decimal(str(index_pmt), "index_or_rate_variable_payment_usd")
        )

    if (
        (lhi_unamort is not None or reloc_cost is not None or term_penalty is not None)
        and isinstance(noncancelable, int)
        and noncancelable > 0
        and total_periodic_pmt is not None
        and total_periodic_pmt > 0
    ):
        compulsion_total = (
            _to_decimal(str(lhi_unamort or 0), "unamortized_leasehold_improvement_usd_at_option_date")
            + _to_decimal(str(reloc_cost or 0), "estimated_relocation_and_downtime_cost_usd")
            + _to_decimal(str(term_penalty or 0), "termination_penalty_usd")
        )
        noncancelable_periods = (Decimal(noncancelable) * Decimal(ppy)) / Decimal(12)
        base_undiscounted = total_periodic_pmt * noncancelable_periods
        if base_undiscounted > 0:
            comp_ratio = (compulsion_total / base_undiscounted).quantize(RATE_PREC, rounding=ROUND_HALF_UP)
            computed["option_compulsion_cost_ratio"] = float(comp_ratio)
            _add_calc(
                node_id="ASC842-G003",
                fn_name="compute_option_compulsion_cost_ratio",
                inputs={
                    "compulsion_cost_total_usd": str(compulsion_total),
                    "noncancelable_undiscounted_payments_usd": str(base_undiscounted.quantize(CENT, rounding=ROUND_HALF_UP)),
                },
                output=comp_ratio,
            )

    # 4. Selected discount rate hierarchy (ASC842-G003)
    implicit_det = _tri_state(term_and_rate.get("rate_implicit_in_lease_readily_determinable"))
    implicit_rate = term_and_rate.get("implicit_rate_pct")
    ibr_rate = term_and_rate.get("collateralized_ibr_pct")
    rf_rate = term_and_rate.get("treasury_risk_free_rate_pct")
    elects_rf = _tri_state(term_and_rate.get("elects_risk_free_discount_rate_this_deal"))

    selected_rate: Decimal | None = None
    if implicit_det == "YES" and implicit_rate is not None:
        selected_rate = _to_decimal(str(implicit_rate), "implicit_rate_pct")
    elif entity_is_pbe == "NO" and elects_rf == "YES" and rf_rate is not None:
        selected_rate = _to_decimal(str(rf_rate), "treasury_risk_free_rate_pct")
    elif ibr_rate is not None:
        selected_rate = _to_decimal(str(ibr_rate), "collateralized_ibr_pct")

    if selected_rate is not None:
        computed["selected_discount_rate_pct"] = float(selected_rate)

    # 5. PV of lease payments (ASC842-G003)
    payment_timing = str(term_and_rate.get("payment_timing", "ARREARS"))
    purchase_rc = _tri_state(term_and_rate.get("purchase_option_reasonably_certain"))
    purchase_price = term_and_rate.get("purchase_option_exercise_price_usd") or 0
    probable_rvg = term_and_rate.get("probable_rvg_payout_usd") or 0

    end_lump = _to_decimal(str(probable_rvg), "probable_rvg_payout_usd")
    if purchase_rc == "YES":
        end_lump += _to_decimal(str(purchase_price), "purchase_option_exercise_price_usd")

    pv_val: Decimal | None = None
    if (
        total_periodic_pmt is not None
        and effective_term is not None
        and selected_rate is not None
        and (effective_term * ppy) % 12 == 0
    ):
        num_periods = (effective_term * ppy) // 12
        pv_val = compute_pv_lease_payments(
            periodic_payment=str(total_periodic_pmt),
            periods=num_periods,
            annual_rate_pct=str(selected_rate),
            periods_per_year=ppy,
            payment_timing=payment_timing,
            end_lump_sum=str(end_lump),
        )
        computed["pv_lease_payments_usd"] = float(pv_val)
        _add_calc(
            node_id="ASC842-G003",
            fn_name="compute_pv_lease_payments",
            inputs={
                "periodic_payment": str(total_periodic_pmt),
                "periods": str(num_periods),
                "annual_rate_pct": str(selected_rate),
                "periods_per_year": str(ppy),
                "payment_timing": payment_timing,
                "end_lump_sum": str(end_lump),
            },
            output=pv_val,
        )

    # 6. Classification ratios (ASC842-G004)
    asset_fv = classification.get("underlying_asset_fair_value_usd")
    rem_life = classification.get("remaining_economic_life_months")
    total_life = classification.get("total_economic_life_months")
    reconfig_cost = classification.get("estimated_reconfiguration_cost_usd")
    end_fv = classification.get("asset_fair_value_at_end_of_term_usd")

    if pv_val is not None and asset_fv is not None and Decimal(str(asset_fv)) > 0:
        pv_fv_ratio = compute_pv_to_fair_value_ratio(pv_val, str(asset_fv))
        computed["pv_to_fair_value_ratio"] = float(pv_fv_ratio)
        _add_calc(
            node_id="ASC842-G004",
            fn_name="compute_pv_to_fair_value_ratio",
            inputs={"pv_lease_payments": str(pv_val), "asset_fair_value": str(asset_fv)},
            output=pv_fv_ratio,
        )

    if effective_term is not None and rem_life is not None and int(rem_life) > 0:
        term_life_ratio = compute_term_to_economic_life_ratio(effective_term, int(rem_life))
        computed["term_to_economic_life_ratio"] = float(term_life_ratio)
        _add_calc(
            node_id="ASC842-G004",
            fn_name="compute_term_to_economic_life_ratio",
            inputs={
                "lease_term_months": str(effective_term),
                "remaining_economic_life_months": str(rem_life),
            },
            output=term_life_ratio,
        )

    if rem_life is not None and total_life is not None and int(rem_life) > 0 and int(total_life) >= int(rem_life):
        rem_total_ratio = compute_remaining_life_at_commencement_ratio(int(rem_life), int(total_life))
        computed["remaining_life_at_commencement_ratio"] = float(rem_total_ratio)
        _add_calc(
            node_id="ASC842-G004",
            fn_name="compute_remaining_life_at_commencement_ratio",
            inputs={
                "remaining_economic_life_months": str(rem_life),
                "total_economic_life_months": str(total_life),
            },
            output=rem_total_ratio,
        )

    if reconfig_cost is not None and end_fv is not None and Decimal(str(end_fv)) > 0:
        reconfig_ratio = (
            _to_decimal(str(reconfig_cost), "estimated_reconfiguration_cost_usd")
            / _to_decimal(str(end_fv), "asset_fair_value_at_end_of_term_usd")
        ).quantize(RATE_PREC, rounding=ROUND_HALF_UP)
        computed["reconfiguration_to_end_fv_ratio"] = float(reconfig_ratio)
        _add_calc(
            node_id="ASC842-G004",
            fn_name="compute_reconfiguration_to_end_fv_ratio",
            inputs={
                "estimated_reconfiguration_cost_usd": str(reconfig_cost),
                "asset_fair_value_at_end_of_term_usd": str(end_fv),
            },
            output=reconfig_ratio,
        )

    # 7. Initial Lease Liability and ROU Asset (ASC842-G005)
    if pv_val is not None:
        prepaid = measurement.get("prepaid_lease_payments_usd", 0) or 0
        incentives = measurement.get("lease_incentives_received_usd", 0) or 0
        idc = measurement.get("initial_direct_costs_usd", 0) or 0
        liab, rou = compute_initial_rou_and_liability(
            pv_lease_payments=pv_val,
            prepaid_payments=str(prepaid),
            initial_direct_costs=str(idc),
            lease_incentives=str(incentives),
        )
        computed["initial_lease_liability_usd"] = float(liab)
        computed["initial_rou_asset_usd"] = float(rou)
        _add_calc(
            node_id="ASC842-G005",
            fn_name="compute_initial_rou_and_liability",
            inputs={
                "pv_lease_payments": str(pv_val),
                "prepaid_payments": str(prepaid),
                "initial_direct_costs": str(idc),
                "lease_incentives": str(incentives),
            },
            output=rou,
        )

    # 8. Wave 2 Lessor, Build-to-Suit, Sale-Leaseback & Partial Termination Metrics
    header = facts.get("header", {})
    lessor = facts.get("lessor") or {}
    bts = facts.get("build_to_suit") or {}
    slb = facts.get("sale_leaseback") or {}
    sublease = facts.get("sublease") or {}
    mod = facts.get("modification") or {}
    fed_resp = enriched.get("federated_responses") or {}

    # 8a. Apply federated ASC 606 Step 4 SSP allocation if returned for Lessor 15-38
    ssp_resp = fed_resp.get("allocate_lessor_components_ssp")
    if isinstance(ssp_resp, Mapping) and ssp_resp.get("allocated_lease_consideration_usd") is not None:
        alloc_l = _to_cents(
            str(ssp_resp["allocated_lease_consideration_usd"]),
            "allocated_lease_consideration_usd",
        )
        computed["allocated_lease_consideration_usd"] = float(alloc_l)
        if ssp_resp.get("allocated_nonlease_consideration_usd") is not None:
            alloc_nl = _to_cents(
                str(ssp_resp["allocated_nonlease_consideration_usd"]),
                "allocated_nonlease_consideration_usd",
            )
            computed["allocated_nonlease_consideration_usd"] = float(alloc_nl)

    # 8b. Sublease underlying-asset ratio override (842-10-25-1)
    if _tri_state(header.get("is_sublease")) == "YES" and isinstance(sublease, Mapping):
        sub_fv = sublease.get("sublease_underlying_asset_fair_value_usd")
        sub_rem = sublease.get("sublease_underlying_asset_remaining_life_months")
        if pv_val is not None and sub_fv is not None and Decimal(str(sub_fv)) > 0:
            sub_pv_fv = compute_pv_to_fair_value_ratio(pv_val, str(sub_fv))
            computed["pv_to_fair_value_ratio"] = float(sub_pv_fv)
            _add_calc(
                node_id="ASC842-G009",
                fn_name="compute_pv_to_fair_value_ratio",
                inputs={"pv_lease_payments": str(pv_val), "asset_fair_value": str(sub_fv)},
                output=sub_pv_fv,
            )
        if effective_term is not None and sub_rem is not None and int(sub_rem) > 0:
            sub_term_life = compute_term_to_economic_life_ratio(effective_term, int(sub_rem))
            computed["term_to_economic_life_ratio"] = float(sub_term_life)
            _add_calc(
                node_id="ASC842-G009",
                fn_name="compute_term_to_economic_life_ratio",
                inputs={
                    "lease_term_months": str(effective_term),
                    "remaining_economic_life_months": str(sub_rem),
                },
                output=sub_term_life,
            )

    # 8c. Lessor PV + 3rd-party RVG ratio & Net Investment / Day-1 P&L (ASU 2021-05)
    if header.get("entity_role") == "LESSOR" and isinstance(lessor, Mapping):
        tp_rvg_pv = lessor.get("third_party_rvg_pv_usd") or 0
        if pv_val is not None and asset_fv is not None and Decimal(str(asset_fv)) > 0:
            combined_pv = (
                pv_val + _to_cents(str(tp_rvg_pv), "third_party_rvg_pv_usd")
            ).quantize(CENT, rounding=ROUND_HALF_UP)
            lessor_ratio = compute_pv_to_fair_value_ratio(combined_pv, str(asset_fv))
            computed["lessor_pv_with_third_party_rvg_to_fv_ratio"] = float(lessor_ratio)
            _add_calc(
                node_id="ASC842-G004",
                fn_name="compute_pv_to_fair_value_ratio",
                inputs={"pv_lease_payments_plus_3p_rvg": str(combined_pv), "asset_fair_value": str(asset_fv)},
                output=lessor_ratio,
            )

        carrying = lessor.get("underlying_asset_carrying_amount_usd")
        ungrv = lessor.get("unguaranteed_residual_asset_fv_usd") or 0
        lessor_idc = lessor.get("lessor_initial_direct_costs_usd") or 0
        if pv_val is not None and carrying is not None:
            ni_res = compute_lessor_net_investment_and_day1_pnl(
                pv_lease_payments=pv_val,
                unguaranteed_residual_fv=str(ungrv),
                carrying_amount=str(carrying),
                annual_rate_pct=str(selected_rate or "0"),
                lease_term_months=int(effective_term or 0),
                lessor_initial_direct_costs=str(lessor_idc),
            )
            ni_val = ni_res["net_investment_in_lease_usd"]
            pnl_val = ni_res["day1_selling_profit_loss_usd"]
            assert isinstance(ni_val, Decimal) and isinstance(pnl_val, Decimal)
            computed["lessor_net_investment_in_lease_usd"] = float(ni_val)
            computed["lessor_day1_selling_profit_loss_usd"] = float(pnl_val)
            computed["would_recognize_day1_selling_loss"] = bool(
                ni_res["would_recognize_day1_selling_loss"]
            )
            _add_calc(
                node_id="ASC842-G004",
                fn_name="compute_lessor_net_investment_and_day1_pnl",
                inputs={
                    "pv_lease_payments": str(pv_val),
                    "unguaranteed_residual_fv": str(ungrv),
                    "carrying_amount": str(carrying),
                    "annual_rate_pct": str(selected_rate or "0"),
                    "lease_term_months": str(int(effective_term or 0)),
                    "lessor_initial_direct_costs": str(lessor_idc),
                },
                output=pnl_val,
            )

    # 8d. Build-to-Suit ratios (ASC 842-40-55-5(b), (d), (e))
    if isinstance(bts, Mapping) and bts:
        imp_life = bts.get("improvements_economic_life_months")
        land_term = bts.get("pre_build_land_lease_term_incl_renewals_months")
        sub_land_term = bts.get("pre_build_land_sublease_term_incl_renewals_months")
        effective_land_term = land_term if land_term is not None else sub_land_term
        if effective_land_term is not None and imp_life is not None and int(imp_life) > 0:
            land_ratio = compute_land_lease_to_improvements_life_ratio(
                int(effective_land_term), int(imp_life)
            )
            computed["bts_land_lease_to_improvements_life_ratio"] = float(land_ratio)
            _add_calc(
                node_id="ASC842-G007",
                fn_name="compute_land_lease_to_improvements_life_ratio",
                inputs={
                    "land_lease_months": str(effective_land_term),
                    "improvements_life_months": str(imp_life),
                },
                output=land_ratio,
            )
        comp_fv = bts.get("completed_asset_fair_value_usd")
        if reconfig_cost is not None and comp_fv is not None and Decimal(str(comp_fv)) > 0:
            bts_reconfig = compute_bts_reconfiguration_ratio(str(reconfig_cost), str(comp_fv))
            computed["bts_reconfiguration_ratio"] = float(bts_reconfig)
            _add_calc(
                node_id="ASC842-G007",
                fn_name="compute_bts_reconfiguration_ratio",
                inputs={
                    "reconfig_cost_usd": str(reconfig_cost),
                    "completed_asset_fv_usd": str(comp_fv),
                },
                output=bts_reconfig,
            )

    # 8e. Sale-Leaseback off-market adjustments (ASC 842-40-30-2)
    if isinstance(slb, Mapping) and slb:
        sale_px = slb.get("sale_price_usd")
        sale_fv = slb.get("asset_fair_value_at_sale_usd")
        if sale_px is not None and sale_fv is not None:
            prepaid_adj, fin_adj = compute_slb_off_market_adjustment(str(sale_px), str(sale_fv))
            computed["slb_prepaid_rent_adjustment_usd"] = float(prepaid_adj)
            computed["slb_additional_financing_adjustment_usd"] = float(fin_adj)
            _add_calc(
                node_id="ASC842-G008",
                fn_name="compute_slb_off_market_adjustment",
                inputs={"sale_price_usd": str(sale_px), "asset_fv_usd": str(sale_fv)},
                output=prepaid_adj if prepaid_adj > ZERO else fin_adj,
            )

    # 8f. Partial termination gain/loss (ASC 842-10-25-13)
    if isinstance(mod, Mapping) and mod:
        pre_rou = mod.get("pre_mod_rou_asset_usd")
        pre_liab = mod.get("pre_mod_lease_liability_usd")
        red_ratio = mod.get("scope_reduction_ratio_pct")
        post_liab = mod.get("updated_lease_payments_usd")
        if pv_val is not None:
            post_liab_val = pv_val
        elif post_liab is not None:
            post_liab_val = _to_cents(str(post_liab), "updated_lease_payments_usd")
        else:
            post_liab_val = None
        if (
            _tri_state(mod.get("reduces_lease_scope_or_term")) == "YES"
            and pre_rou is not None
            and pre_liab is not None
            and red_ratio is not None
            and post_liab_val is not None
        ):
            pt_method = str(mod.get("partial_termination_accounting_method") or "PROPORTIONAL_REDUCTION")
            rou_red, pt_gl = compute_partial_termination_gain_loss(
                pre_rou_usd=str(pre_rou),
                pre_liab_usd=str(pre_liab),
                scope_reduction_ratio_pct=str(red_ratio),
                post_liab_usd=post_liab_val,
                method=pt_method,
            )
            computed["partial_termination_rou_reduction_usd"] = float(rou_red)
            computed["partial_termination_gain_loss_usd"] = float(pt_gl)
            _add_calc(
                node_id="ASC842-G006",
                fn_name="compute_partial_termination_gain_loss",
                inputs={
                    "pre_rou_usd": str(pre_rou),
                    "pre_liab_usd": str(pre_liab),
                    "scope_reduction_ratio_pct": str(red_ratio),
                    "post_liab_usd": str(post_liab_val),
                    "method": pt_method,
                },
                output=pt_gl,
            )

    return enriched, calc_steps
