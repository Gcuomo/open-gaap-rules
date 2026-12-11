"""Exact decimal.Decimal financial math engine for ASC 606 (Steps 3, 4 & Modifications).

All monetary arithmetic strictly uses ``decimal.Decimal`` initialized from strings,
integers, or Decimal instances—raw floats and booleans are rejected. Currency
outputs use explicit ``ROUND_HALF_UP`` quantization and exact penny reconciliation.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_DOWN, ROUND_HALF_UP
from typing import Iterable, Mapping, Sequence, Union

DecimalInput = Union[Decimal, str, int]

CENT = Decimal("0.01")
RATE_PREC = Decimal("0.0001")
ZERO = Decimal("0.00")
ONE = Decimal("1")


@dataclass(frozen=True)
class ProspectiveBlendedResult:
    """Result of an ASC 606-10-25-13(a) prospective termination-and-new blended rate calculation."""

    total_remaining_consideration_usd: Decimal
    total_remaining_units: Decimal
    blended_unit_rate_usd: Decimal
    blended_unit_rate_exact_4dp: Decimal


@dataclass(frozen=True)
class CatchUpResult:
    """Result of an ASC 606-10-25-13(b) cumulative catch-up adjustment calculation."""

    updated_transaction_price_usd: Decimal
    updated_percent_complete: Decimal
    cumulative_revenue_to_date_usd: Decimal
    revenue_previously_recognized_usd: Decimal
    catch_up_adjustment_usd: Decimal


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


def compute_variable_consideration(
    scenarios: Sequence[Mapping[str, DecimalInput]],
    method: str,
) -> Decimal:
    """Compute variable consideration via EXPECTED_VALUE or MOST_LIKELY_AMOUNT (ASC 606-10-32-8).

    Validates that scenario probabilities lie in [0, 1] and sum exactly to 1.00.
    """
    if not scenarios:
        raise ValueError("scenarios must contain at least one outcome.")

    parsed: list[tuple[Decimal, Decimal]] = []
    prob_sum = Decimal("0")
    for idx, item in enumerate(scenarios):
        if "amount" not in item or "probability" not in item:
            raise ValueError(f"scenarios[{idx}] must contain 'amount' and 'probability'.")
        amount = _to_decimal(item["amount"], f"scenarios[{idx}].amount")
        prob = _to_decimal(item["probability"], f"scenarios[{idx}].probability")
        if prob < Decimal("0") or prob > ONE:
            raise ValueError(f"scenarios[{idx}].probability must be in [0, 1], got {prob}.")
        parsed.append((amount, prob))
        prob_sum += prob

    if prob_sum != ONE:
        raise ValueError(
            f"Scenario probabilities must sum to exactly 1, got {prob_sum}."
        )

    normalized_method = method.strip().upper()
    if normalized_method == "EXPECTED_VALUE":
        weighted = sum((amount * prob for amount, prob in parsed), Decimal("0"))
        return weighted.quantize(CENT, rounding=ROUND_HALF_UP)

    if normalized_method == "MOST_LIKELY_AMOUNT":
        max_prob = max(prob for _, prob in parsed)
        winners = [amount for amount, prob in parsed if prob == max_prob]
        if len(winners) > 1:
            raise ValueError(
                f"Ambiguous MOST_LIKELY_AMOUNT: {len(winners)} scenarios tied at probability {max_prob}."
            )
        return winners[0].quantize(CENT, rounding=ROUND_HALF_UP)

    raise ValueError(
        f"Unsupported estimation method '{method}'. Expected 'EXPECTED_VALUE' or 'MOST_LIKELY_AMOUNT'."
    )


def compute_relative_ssp_allocation(
    transaction_price: DecimalInput,
    item_ssps: Mapping[str, DecimalInput],
) -> dict[str, Decimal]:
    """Allocate transaction price pro-rata by relative SSP with largest-remainder penny tie-out.

    Guarantees ``sum(allocated.values()) == transaction_price`` to the exact cent.
    """
    if not item_ssps:
        raise ValueError("item_ssps must contain at least one performance obligation.")

    tp = _to_cents(transaction_price, "transaction_price")
    if tp < ZERO:
        raise ValueError(f"transaction_price cannot be negative, got {tp}.")

    parsed_ssps: dict[str, Decimal] = {}
    for item_id, raw_ssp in item_ssps.items():
        ssp = _to_decimal(raw_ssp, f"item_ssps[{item_id}]")
        if ssp <= Decimal("0"):
            raise ValueError(f"SSP for '{item_id}' must be strictly positive, got {ssp}.")
        parsed_ssps[item_id] = ssp

    total_ssp = sum(parsed_ssps.values(), Decimal("0"))

    if len(parsed_ssps) == 1:
        only_id = next(iter(parsed_ssps))
        return {only_id: tp}

    floored: dict[str, Decimal] = {}
    remainders: list[tuple[Decimal, str]] = []
    for item_id, ssp in parsed_ssps.items():
        exact_share = (tp * ssp) / total_ssp
        base_cents = exact_share.quantize(CENT, rounding=ROUND_DOWN)
        floored[item_id] = base_cents
        remainders.append((exact_share - base_cents, item_id))

    allocated_sum = sum(floored.values(), ZERO)
    residual_pennies = int(((tp - allocated_sum) / CENT).to_integral_exact())

    # Deterministic largest-remainder order (highest fractional remainder, then ascending item_id)
    remainders.sort(key=lambda pair: (-pair[0], pair[1]))
    allocated = dict(floored)
    for idx in range(residual_pennies):
        _, target_id = remainders[idx]
        allocated[target_id] = (allocated[target_id] + CENT).quantize(CENT, rounding=ROUND_HALF_UP)

    assert sum(allocated.values(), ZERO) == tp, "Relative SSP penny reconciliation failed."
    return allocated


def compute_residual_allocation(
    transaction_price: DecimalInput,
    observable_item_ssps: Mapping[str, DecimalInput],
    residual_item_id: str,
    *,
    residual_eligible: bool,
) -> dict[str, Decimal]:
    """Compute ASC 606-10-32-34(c) residual SSP allocation (strictly guarded by Rego eligibility).

    Rejects ineligible calls and negative residuals.
    """
    if not residual_eligible:
        raise ValueError(
            "Residual approach is prohibited unless ASC 606-10-32-34(c) eligibility is established."
        )
    if not observable_item_ssps:
        raise ValueError("observable_item_ssps must contain at least one observable item.")
    if not residual_item_id or residual_item_id in observable_item_ssps:
        raise ValueError(
            f"residual_item_id '{residual_item_id}' must be non-empty and distinct from observable items."
        )

    tp = _to_cents(transaction_price, "transaction_price")
    if tp < ZERO:
        raise ValueError(f"transaction_price cannot be negative, got {tp}.")

    allocated: dict[str, Decimal] = {}
    observable_sum = ZERO
    for item_id, raw_ssp in observable_item_ssps.items():
        ssp = _to_cents(raw_ssp, f"observable_item_ssps[{item_id}]")
        if ssp <= ZERO:
            raise ValueError(f"Observable SSP for '{item_id}' must be positive, got {ssp}.")
        allocated[item_id] = ssp
        observable_sum += ssp

    residual = (tp - observable_sum).quantize(CENT, rounding=ROUND_HALF_UP)
    if residual < ZERO:
        raise ValueError(
            f"Residual allocation produced a negative amount ({residual:.2f}); "
            f"observable SSP sum ({observable_sum:.2f}) exceeds transaction price ({tp:.2f})."
        )

    allocated[residual_item_id] = residual
    assert sum(allocated.values(), ZERO) == tp, "Residual allocation tie-out failed."
    return allocated


def compute_discount_subset_allocation(
    transaction_price: DecimalInput,
    item_ssps: Mapping[str, DecimalInput],
    discount_subset_ids: Iterable[str],
    *,
    qualifies_32_37: bool,
) -> dict[str, Decimal]:
    """Allocate qualifying bundle discount exclusively to subset obligations (ASC 606-10-32-37)."""
    if not qualifies_32_37:
        raise ValueError(
            "Discount subset allocation requires all ASC 606-10-32-37 criteria to be satisfied."
        )
    if not item_ssps:
        raise ValueError("item_ssps must not be empty.")

    tp = _to_cents(transaction_price, "transaction_price")
    parsed_ssps: dict[str, Decimal] = {
        item_id: _to_cents(raw_ssp, f"item_ssps[{item_id}]")
        for item_id, raw_ssp in item_ssps.items()
    }
    for item_id, ssp in parsed_ssps.items():
        if ssp <= ZERO:
            raise ValueError(f"SSP for '{item_id}' must be positive, got {ssp}.")

    subset_set = set(discount_subset_ids)
    if not subset_set:
        raise ValueError("discount_subset_ids must contain at least one item.")
    unknown = subset_set - set(parsed_ssps.keys())
    if unknown:
        raise ValueError(f"Unknown item IDs in discount_subset_ids: {sorted(unknown)}.")
    if subset_set == set(parsed_ssps.keys()):
        raise ValueError("discount_subset_ids must be a proper subset of all performance obligations.")

    total_ssp = sum(parsed_ssps.values(), ZERO)
    total_discount = (total_ssp - tp).quantize(CENT, rounding=ROUND_HALF_UP)
    if total_discount < ZERO:
        raise ValueError(
            f"No bundle discount exists: transaction price ({tp:.2f}) exceeds total SSP ({total_ssp:.2f})."
        )

    subset_ssps = {k: v for k, v in parsed_ssps.items() if k in subset_set}
    subset_ssp_total = sum(subset_ssps.values(), ZERO)
    if total_discount > subset_ssp_total:
        raise ValueError(
            f"Total discount ({total_discount:.2f}) exceeds subset SSP total ({subset_ssp_total:.2f})."
        )

    subset_target = (subset_ssp_total - total_discount).quantize(CENT, rounding=ROUND_HALF_UP)
    subset_allocated = compute_relative_ssp_allocation(subset_target, subset_ssps)

    allocated: dict[str, Decimal] = {}
    for item_id, ssp in parsed_ssps.items():
        allocated[item_id] = subset_allocated[item_id] if item_id in subset_set else ssp

    assert sum(allocated.values(), ZERO) == tp, "Discount subset allocation tie-out failed."
    return allocated


def compute_prospective_blended_rate(
    remaining_original_consideration: DecimalInput,
    additional_consideration: DecimalInput,
    remaining_original_units: DecimalInput,
    additional_units: DecimalInput,
) -> ProspectiveBlendedResult:
    """Compute prospective blended unit price under ASC 606-10-25-13(a)."""
    rem_cons = _to_cents(remaining_original_consideration, "remaining_original_consideration")
    add_cons = _to_cents(additional_consideration, "additional_consideration")
    rem_units = _to_decimal(remaining_original_units, "remaining_original_units")
    add_units = _to_decimal(additional_units, "additional_units")

    if rem_units < Decimal("0") or add_units < Decimal("0"):
        raise ValueError("Remaining and additional units cannot be negative.")
    total_units = rem_units + add_units
    if total_units <= Decimal("0"):
        raise ValueError("Total remaining units must be strictly positive.")

    total_cons = (rem_cons + add_cons).quantize(CENT, rounding=ROUND_HALF_UP)
    if total_cons < ZERO:
        raise ValueError("Total remaining consideration cannot be negative.")

    exact_rate = total_cons / total_units
    return ProspectiveBlendedResult(
        total_remaining_consideration_usd=total_cons,
        total_remaining_units=total_units,
        blended_unit_rate_usd=exact_rate.quantize(CENT, rounding=ROUND_HALF_UP),
        blended_unit_rate_exact_4dp=exact_rate.quantize(RATE_PREC, rounding=ROUND_HALF_UP),
    )


def compute_modification_catch_up(
    updated_transaction_price: DecimalInput,
    updated_percent_complete: DecimalInput,
    revenue_previously_recognized: DecimalInput,
) -> CatchUpResult:
    """Compute exact cumulative catch-up adjustment under ASC 606-10-25-13(b)."""
    updated_tp = _to_cents(updated_transaction_price, "updated_transaction_price")
    pct = _to_decimal(updated_percent_complete, "updated_percent_complete")
    prior_rev = _to_cents(revenue_previously_recognized, "revenue_previously_recognized")

    if updated_tp < ZERO:
        raise ValueError(f"updated_transaction_price cannot be negative, got {updated_tp}.")
    if pct < Decimal("0") or pct > ONE:
        raise ValueError(f"updated_percent_complete must be in [0, 1], got {pct}.")

    cum_rev = (updated_tp * pct).quantize(CENT, rounding=ROUND_HALF_UP)
    adjustment = (cum_rev - prior_rev).quantize(CENT, rounding=ROUND_HALF_UP)

    assert (prior_rev + adjustment).quantize(CENT, rounding=ROUND_HALF_UP) == cum_rev
    return CatchUpResult(
        updated_transaction_price_usd=updated_tp,
        updated_percent_complete=pct,
        cumulative_revenue_to_date_usd=cum_rev,
        revenue_previously_recognized_usd=prior_rev,
        catch_up_adjustment_usd=adjustment,
    )


def compute_commission_rate_spread(
    initial_rate: DecimalInput,
    renewal_rate: DecimalInput,
) -> Decimal:
    """Compute exact Decimal renewal commission spread under ASC 340-40-35-1.

    Rates must be supplied as decimal fractions in [0, 1] (e.g., ``"0.08"`` for 8%).
    Floored at ``Decimal("0.0000")`` when renewal rate >= initial rate (higher renewal
    commissions remain commensurate). Strictly rejects raw floats and booleans.
    """
    init_dec = _to_decimal(initial_rate, "initial_rate")
    ren_dec = _to_decimal(renewal_rate, "renewal_rate")
    if init_dec < Decimal("0") or init_dec > ONE:
        raise ValueError(f"initial_rate must be in [0, 1], got {init_dec}.")
    if ren_dec < Decimal("0") or ren_dec > ONE:
        raise ValueError(f"renewal_rate must be in [0, 1], got {ren_dec}.")
    spread = init_dec - ren_dec
    if spread < Decimal("0"):
        spread = Decimal("0")
    return spread.quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_incremental_option_discount(
    standard_discount: DecimalInput,
    option_discount: DecimalInput,
) -> Decimal:
    """Compute exact Decimal incremental option discount under ASC 606-10-55-42.

    Discounts must be supplied as decimal fractions in [0, 1] (e.g., ``"0.20"`` for 20%).
    Floored at ``Decimal("0.0000")`` when option_discount <= standard_discount.
    Strictly rejects raw floats and booleans.
    """
    std_dec = _to_decimal(standard_discount, "standard_discount")
    opt_dec = _to_decimal(option_discount, "option_discount")
    if std_dec < Decimal("0") or std_dec > ONE:
        raise ValueError(f"standard_discount must be in [0, 1], got {std_dec}.")
    if opt_dec < Decimal("0") or opt_dec > ONE:
        raise ValueError(f"option_discount must be in [0, 1], got {opt_dec}.")
    inc = opt_dec - std_dec
    if inc < Decimal("0"):
        inc = Decimal("0")
    return inc.quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_rework_cost_ratio(
    estimated_rework_cost_usd: DecimalInput,
    contract_price_usd: DecimalInput,
) -> Decimal:
    """Compute exact Decimal rework cost ratio (estimated_rework_cost_usd / contract_price_usd).

    Used for Layer 0 operational economic-loss evaluation; strictly rejects raw floats/bools.
    """
    rework = _to_decimal(estimated_rework_cost_usd, "estimated_rework_cost_usd")
    price = _to_decimal(contract_price_usd, "contract_price_usd")
    if rework < Decimal("0"):
        raise ValueError(f"estimated_rework_cost_usd cannot be negative, got {rework}.")
    if price <= Decimal("0"):
        raise ValueError(f"contract_price_usd must be strictly positive, got {price}.")
    return (rework / price).quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_concession_frequency_pct(
    credit_memo_count: DecimalInput,
    invoice_count: DecimalInput,
) -> Decimal:
    """Compute exact Decimal historical credit-memo frequency (credit_memo_count / invoice_count).

    Strictly rejects raw floats/bools, negative counts, non-positive invoice_count,
    or credit_memo_count exceeding invoice_count.
    """
    memos = _to_decimal(credit_memo_count, "credit_memo_count")
    invoices = _to_decimal(invoice_count, "invoice_count")
    if memos < Decimal("0"):
        raise ValueError(f"credit_memo_count cannot be negative, got {memos}.")
    if invoices <= Decimal("0"):
        raise ValueError(f"invoice_count must be strictly positive, got {invoices}.")
    if memos > invoices:
        raise ValueError(
            f"credit_memo_count ({memos}) cannot exceed invoice_count ({invoices})."
        )
    return (memos / invoices).quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_ssp_corridor_coverage(
    in_corridor_count: DecimalInput,
    total_sales_count: DecimalInput,
) -> Decimal:
    """Compute exact Decimal share of standalone sales inside the corporate SSP corridor."""
    in_corr = _to_decimal(in_corridor_count, "in_corridor_count")
    total = _to_decimal(total_sales_count, "total_sales_count")
    if in_corr < Decimal("0"):
        raise ValueError(f"in_corridor_count cannot be negative, got {in_corr}.")
    if total <= Decimal("0"):
        raise ValueError(f"total_sales_count must be strictly positive, got {total}.")
    if in_corr > total:
        raise ValueError(
            f"in_corridor_count ({in_corr}) cannot exceed total_sales_count ({total})."
        )
    return (in_corr / total).quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_ssp_min_max_ratio(
    min_price_usd: DecimalInput,
    max_price_usd: DecimalInput,
) -> Decimal:
    """Compute exact Decimal standalone price dispersion ratio (max_price_usd / min_price_usd)."""
    min_p = _to_decimal(min_price_usd, "min_price_usd")
    max_p = _to_decimal(max_price_usd, "max_price_usd")
    if min_p <= Decimal("0"):
        raise ValueError(f"min_price_usd must be strictly positive, got {min_p}.")
    if max_p < min_p:
        raise ValueError(
            f"max_price_usd ({max_p}) cannot be less than min_price_usd ({min_p})."
        )
    return (max_p / min_p).quantize(RATE_PREC, rounding=ROUND_HALF_UP)


def compute_discount_variance_pct(
    current_discount_pct: DecimalInput,
    historical_discount_pct: DecimalInput,
) -> Decimal:
    """Compute exact Decimal absolute variance between current and historical subset discount."""
    curr = _to_decimal(current_discount_pct, "current_discount_pct")
    hist = _to_decimal(historical_discount_pct, "historical_discount_pct")
    if curr < Decimal("0") or curr > ONE:
        raise ValueError(f"current_discount_pct must be in [0, 1], got {curr}.")
    if hist < Decimal("0") or hist > ONE:
        raise ValueError(f"historical_discount_pct must be in [0, 1], got {hist}.")
    return abs(curr - hist).quantize(RATE_PREC, rounding=ROUND_HALF_UP)
