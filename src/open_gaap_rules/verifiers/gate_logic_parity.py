"""Declarative Gate Logic Evaluator, Referential Integrity Checker, and Live OPA Rego Parity Verifier.

Evaluates ``metadata/<topic>_gate_logic.json`` strictly using exact ``Decimal`` math
and compares live verdicts against OPA Rego across all conformance examples in
``examples/conformance/``.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from open_gaap_rules.calculators.asc842_math import populate_asc842_computed_fields
from open_gaap_rules.federation.orchestrator import compile_federated_proof
from open_gaap_rules.opa_runner import OPARunner
from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.proofs.compiler import precompute_decimal_steps
from open_gaap_rules.topics import get_topic

# Mapping of ASC 606 Layer 0 per-item helper gates to their OPA predicate evaluate calls
ASC606_HELPER_PREDICATE_SPECS: dict[str, tuple[str, str]] = {
    "ASC606-G007": ("data.usgaap.asc606.predicates.readily_available", "promised_item"),
    "ASC606-G008": ("data.usgaap.asc606.predicates.series_criteria", "promised_item"),
    "ASC606-G009": ("data.usgaap.asc606.predicates.context_distinctness", "promised_item"),
    "ASC606-G014": ("data.usgaap.asc606.predicates.ssp_variability", "ssp_observation"),
    "ASC606-G017": ("data.usgaap.asc606.predicates.ip_functionality", "promised_item"),
    "ASC606-G018": ("data.usgaap.asc606.predicates.alternative_use", "promised_item"),
    "ASC606-G019": ("data.usgaap.asc606.predicates.right_to_payment_margin", "promised_item"),
    "ASC606-G020": ("data.usgaap.asc606.predicates.over_time_transfer", "over_time_ab"),
    "ASC606-G021": ("data.usgaap.asc606.predicates.customer_acceptance", "pit_facts"),
    "ASC606-G023": ("data.usgaap.asc606.predicates.pa_inventory_and_pricing", "pa_facts"),
    "ASC606-G025": ("data.usgaap.asc606.predicates.warranty_nature", "promised_item"),
}


@dataclass(frozen=True)
class ParityCheckResult:
    """Single live Rego vs. declarative gate_logic parity assertion."""

    topic: str
    example_id: str
    gate_id: str
    opa_verdict: str
    gate_logic_verdict: str
    matched: bool


def _to_decimal(val: Any) -> Decimal | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return Decimal(str(val))
    except (InvalidOperation, ValueError):
        return None


def _normalize_tri_state(val: Any) -> Any:
    if val is True:
        return "YES"
    if val is False:
        return "NO"
    return val


def _resolve_dotted(mapping: Mapping[str, Any], dotted_path: str) -> tuple[bool, Any]:
    cur: Any = mapping
    for seg in dotted_path.split("."):
        if not isinstance(cur, Mapping) or seg not in cur:
            return False, None
        cur = cur[seg]
    return True, cur


def _resolve_json_pointer_values(
    payload: Mapping[str, Any],
    json_path: str,
    *,
    current_item: Mapping[str, Any] | None = None,
    item_collection_path: str | None = None,
) -> list[tuple[bool, Any]]:
    """Resolve a schema leaf json_path against payload (supporting ``[]`` arrays and CURRENT_ITEM)."""
    if (
        current_item is not None
        and item_collection_path
        and json_path.startswith(item_collection_path + "[]/")
    ):
        sub_path = json_path[len(item_collection_path) + 3 :]
        cur: Any = current_item
        for seg in sub_path.split("/"):
            if not isinstance(cur, Mapping) or seg not in cur:
                return [(False, None)]
            cur = cur[seg]
        return [(True, cur)]

    segments = [s for s in json_path.strip("/").split("/") if s]

    def _walk(node: Any, idx: int) -> list[tuple[bool, Any]]:
        if idx >= len(segments):
            return [(True, node)]
        seg = segments[idx]
        is_arr = seg.endswith("[]")
        key = seg[:-2] if is_arr else seg
        if not isinstance(node, Mapping) or key not in node:
            return [(False, None)]
        child = node[key]
        if is_arr:
            if not isinstance(child, list):
                return [(False, None)]
            if not child:
                return []
            out: list[tuple[bool, Any]] = []
            for elem in child:
                out.extend(_walk(elem, idx + 1))
            return out
        return _walk(child, idx + 1)

    return _walk(payload, 0)


def _compare_single(
    exists: bool,
    actual: Any,
    comparator: str,
    expected: Any = None,
) -> bool:
    if comparator == "EXISTS":
        return exists and actual is not None
    if comparator == "IS_NULL":
        return (not exists) or actual is None
    if comparator == "IS_TRUTHY":
        return exists and (actual is True or actual == "YES")
    if comparator == "IS_FALSY":
        return exists and (actual is False or actual == "NO")

    if not exists or actual is None:
        return False

    if comparator in {"EQ", "NE", "IN", "NOT_IN"}:
        # Normalize boolean <-> YES/NO when comparing against tri-state string literals
        if isinstance(expected, str) and expected in {"YES", "NO", "UNCLEAR"}:
            lhs = _normalize_tri_state(actual)
            rhs = expected
        elif isinstance(expected, list) and any(
            isinstance(x, str) and x in {"YES", "NO", "UNCLEAR"} for x in expected
        ):
            lhs = _normalize_tri_state(actual)
            rhs = expected
        else:
            lhs = actual
            rhs = expected

        # Exact Decimal comparison when both sides are numeric
        d_lhs = _to_decimal(lhs)
        d_rhs = _to_decimal(rhs) if not isinstance(rhs, list) else None
        if comparator == "EQ":
            if d_lhs is not None and d_rhs is not None:
                return d_lhs == d_rhs
            return lhs == rhs
        if comparator == "NE":
            if d_lhs is not None and d_rhs is not None:
                return d_lhs != d_rhs
            return lhs != rhs
        if comparator == "IN":
            return isinstance(rhs, list) and lhs in rhs
        if comparator == "NOT_IN":
            return isinstance(rhs, list) and lhs not in rhs

    # Numeric ordering comparators using exact Decimal
    d_lhs = _to_decimal(actual)
    d_rhs = _to_decimal(expected)
    if d_lhs is None or d_rhs is None:
        return False
    if comparator == "GT":
        return d_lhs > d_rhs
    if comparator == "GTE":
        return d_lhs >= d_rhs
    if comparator == "LT":
        return d_lhs < d_rhs
    if comparator == "LTE":
        return d_lhs <= d_rhs
    raise ValueError(f"Unsupported comparator: {comparator}")


def _resolve_leaf_values(
    payload: Mapping[str, Any],
    raw_paths: str | list[str],
    *,
    current_item: Mapping[str, Any] | None = None,
    item_collection_path: str | None = None,
) -> list[tuple[bool, Any]]:
    """Resolve a canonical leaf across its primary json_path and optional alias_paths."""
    paths = [raw_paths] if isinstance(raw_paths, str) else list(raw_paths)
    if current_item is not None and item_collection_path:
        prefix = item_collection_path + "[]/"
        preferred = [p for p in paths if p.startswith(prefix)]
        if preferred:
            paths = preferred + [p for p in paths if p not in preferred]

    first_res: list[tuple[bool, Any]] = []
    for idx, jpath in enumerate(paths):
        res = _resolve_json_pointer_values(
            payload,
            jpath,
            current_item=current_item,
            item_collection_path=item_collection_path,
        )
        if idx == 0:
            first_res = res
        if any(ex for ex, _ in res):
            return res
    return first_res


def _eval_condition(
    expr: Mapping[str, Any],
    payload: Mapping[str, Any],
    *,
    leaf_paths_by_id: Mapping[str, str | list[str]],
    policy: Mapping[str, Any],
    shared_context: Mapping[str, Any],
    current_item: Mapping[str, Any] | None = None,
    item_collection_path: str | None = None,
) -> bool:
    op = expr["op"]
    if op == "ELSE":
        return True
    if op == "ALL_OF":
        return all(
            _eval_condition(
                sub,
                payload,
                leaf_paths_by_id=leaf_paths_by_id,
                policy=policy,
                shared_context=shared_context,
                current_item=current_item,
                item_collection_path=item_collection_path,
            )
            for sub in expr["operands"]
        )
    if op == "ANY_OF":
        return any(
            _eval_condition(
                sub,
                payload,
                leaf_paths_by_id=leaf_paths_by_id,
                policy=policy,
                shared_context=shared_context,
                current_item=current_item,
                item_collection_path=item_collection_path,
            )
            for sub in expr["operands"]
        )
    if op == "NOT":
        return not _eval_condition(
            expr["operand"],
            payload,
            leaf_paths_by_id=leaf_paths_by_id,
            policy=policy,
            shared_context=shared_context,
            current_item=current_item,
            item_collection_path=item_collection_path,
        )
    if op == "SHARED_CONTEXT":
        path = str(expr["path"])
        rel = path[len("shared_context.") :] if path.startswith("shared_context.") else path
        exists, val = _resolve_dotted(shared_context, rel)
        return _compare_single(exists, val, str(expr["comparator"]), expr.get("value"))

    if op == "LEAF":
        leaf_id = str(expr["leaf_id"])
        jpaths = leaf_paths_by_id[leaf_id]
        quant = expr.get("quantifier", "CURRENT_ITEM" if current_item is not None else "ANY")
        use_item = current_item if quant == "CURRENT_ITEM" else None
        resolved = _resolve_leaf_values(
            payload,
            jpaths,
            current_item=use_item,
            item_collection_path=item_collection_path if quant == "CURRENT_ITEM" else None,
        )
        comp = str(expr["comparator"])
        if "compare_leaf_id" in expr:
            rhs_paths = leaf_paths_by_id[str(expr["compare_leaf_id"])]
            rhs_resolved = _resolve_leaf_values(
                payload,
                rhs_paths,
                current_item=use_item,
                item_collection_path=item_collection_path if quant == "CURRENT_ITEM" else None,
            )
            if not resolved or not rhs_resolved:
                return False
            rhs_exists, rhs_val = rhs_resolved[0]
            if not rhs_exists or rhs_val is None:
                return False
            expected = rhs_val
        else:
            expected = expr.get("value")

        if not resolved:
            return comp == "IS_NULL"
        if quant == "ALL":
            return all(_compare_single(ex, v, comp, expected) for ex, v in resolved)
        return any(_compare_single(ex, v, comp, expected) for ex, v in resolved)

    if op == "CALC_VS_POLICY":
        pol_exists, pol_raw = _resolve_dotted(policy, str(expr["policy_key"]))
        if not pol_exists:
            return False
        pol_dec = _to_decimal(pol_raw)
        if pol_dec is None:
            return False
        if "policy_multiplier" in expr:
            pol_dec = pol_dec * _to_decimal(expr["policy_multiplier"])  # type: ignore[operator]

        quant = expr.get("quantifier", "CURRENT_ITEM" if current_item is not None else "ANY")
        use_item = current_item if quant == "CURRENT_ITEM" else None
        col_path = item_collection_path if quant == "CURRENT_ITEM" else None
        comp = str(expr["comparator"])
        use_abs = bool(expr.get("use_abs", False))
        scale = _to_decimal(expr["scale_factor"]) if "scale_factor" in expr else None

        if "leaf_id" in expr:
            vals = _resolve_leaf_values(
                payload,
                leaf_paths_by_id[str(expr["leaf_id"])],
                current_item=use_item,
                item_collection_path=col_path,
            )
            nums: list[Decimal] = []
            for ex, v in vals:
                if not ex:
                    continue
                d = _to_decimal(v)
                if d is not None:
                    if use_abs:
                        d = abs(d)
                    if scale is not None:
                        d = d * scale
                    nums.append(d)
        else:
            num_vals = _resolve_leaf_values(
                payload,
                leaf_paths_by_id[str(expr["ratio_numerator_leaf_id"])],
                current_item=use_item,
                item_collection_path=col_path,
            )
            den_vals = _resolve_leaf_values(
                payload,
                leaf_paths_by_id[str(expr["ratio_denominator_leaf_id"])],
                current_item=use_item,
                item_collection_path=col_path,
            )
            nums = []
            for (nex, nv), (dex, dv) in zip(num_vals, den_vals):
                if not (nex and dex):
                    continue
                dn = _to_decimal(nv)
                dd = _to_decimal(dv)
                if dn is not None and dd is not None and dd != 0:
                    ratio = dn / dd
                    if use_abs:
                        ratio = abs(ratio)
                    if scale is not None:
                        ratio = ratio * scale
                    nums.append(ratio)

        if not nums:
            return False
        if quant == "ALL":
            return all(_compare_single(True, n, comp, pol_dec) for n in nums)
        return any(_compare_single(True, n, comp, pol_dec) for n in nums)

    raise ValueError(f"Unsupported gate_logic operator: {op}")


def _apply_pass2_override(
    raw_verdict: str,
    gate_spec: Mapping[str, Any],
    payload: Mapping[str, Any],
    *,
    item_id: str | None = None,
) -> str:
    if raw_verdict != "AMBIGUOUS_NEEDS_JUDGMENT":
        return raw_verdict
    ov = gate_spec.get("pass2_override")
    if not isinstance(ov, Mapping):
        return raw_verdict
    rj = payload.get("resolved_judgments", {})
    if not isinstance(rj, Mapping):
        return raw_verdict
    slot_obj = rj.get(ov["judgment_slot"])
    if ov.get("per_item") and item_id is not None and isinstance(slot_obj, Mapping):
        slot_obj = slot_obj.get(item_id)
    if (
        isinstance(slot_obj, Mapping)
        and slot_obj.get("verified_gates_passed") is True
        and slot_obj.get("verdict") in ov["valid_verdicts"]
    ):
        verdict = str(slot_obj["verdict"])
        vmap = ov.get("override_verdict_map", {})
        return str(vmap.get(verdict, verdict))
    return raw_verdict


def evaluate_gate_logic(
    gate_spec: Mapping[str, Any],
    payload: Mapping[str, Any],
    *,
    leaf_paths_by_id: Mapping[str, str | list[str]],
    policy: Mapping[str, Any],
    shared_context: Mapping[str, Any] | None = None,
    item_override: Mapping[str, Any] | None = None,
) -> str | list[str]:
    """Evaluate a declarative gate_logic specification deterministically."""
    sc = shared_context if shared_context is not None else payload.get("shared_context", {})
    if not isinstance(sc, Mapping):
        sc = {}
    scope = gate_spec.get("scope", "CONTRACT")
    eval_mode = gate_spec["evaluation_mode"]
    col_path = gate_spec.get("item_collection_path")

    def _eval_one(item: Mapping[str, Any] | None) -> str | list[str]:
        if "precondition" in gate_spec:
            ok = _eval_condition(
                gate_spec["precondition"],
                payload,
                leaf_paths_by_id=leaf_paths_by_id,
                policy=policy,
                shared_context=sc,
                current_item=item,
                item_collection_path=col_path,
            )
            if not ok:
                return str(gate_spec.get("not_applicable_verdict", "PRUNED"))

        matched: list[str] = []
        for branch in gate_spec["branches"]:
            if _eval_condition(
                branch["when"],
                payload,
                leaf_paths_by_id=leaf_paths_by_id,
                policy=policy,
                shared_context=sc,
                current_item=item,
                item_collection_path=col_path,
            ):
                verdict = str(branch["verdict"])
                if eval_mode == "FIRST_MATCH_PRECEDENCE":
                    item_id = (
                        str(item.get("item_id") or item.get("obligation_id") or "")
                        if item is not None
                        else None
                    )
                    return _apply_pass2_override(verdict, gate_spec, payload, item_id=item_id)
                matched.append(verdict)
        if eval_mode == "ALL_APPLICABLE":
            return matched
        raise ValueError(f"Gate {gate_spec['gate_id']} had no matching branch.")

    if scope == "PER_ITEM":
        if item_override is not None:
            return _eval_one(item_override)
        assert isinstance(col_path, str)
        col_resolved = _resolve_json_pointer_values(payload, col_path)
        items = col_resolved[0][1] if col_resolved and col_resolved[0][0] and isinstance(col_resolved[0][1], list) else []
        agg = gate_spec.get("item_aggregation")
        if not items:
            if agg:
                return str(agg.get("empty_verdict", "PRUNED"))
            return str(gate_spec.get("not_applicable_verdict", "PRUNED"))

        per_item_results = [_eval_one(it) for it in items]
        if agg:
            flat = [r for r in per_item_results if isinstance(r, str)]
            for pv in agg.get("priority_verdicts", []):
                if pv in flat:
                    return str(pv)
            mode = agg["mode"]
            if mode == "UNANIMOUS_OR_DEFAULT":
                target = agg.get("unanimous_match_verdict")
                if flat and all(v == target for v in flat):
                    return str(agg["unanimous_output"])
                if flat and all(v == "NON_DISTINCT" for v in flat):
                    return "NONE_DISTINCT"
            return str(agg.get("default_verdict", flat[0]))

        # Non-aggregated helper gate: return first non-pruned verdict if any, else pruned verdict
        na = str(gate_spec.get("not_applicable_verdict", "PRUNED"))
        active_results = [r for r in per_item_results if r != na]
        if not active_results:
            return na
        return active_results[0]

    return _eval_one(None)


def collect_referenced_symbols(
    gate_logic_doc: Mapping[str, Any],
) -> tuple[set[str], set[str], set[str], set[str]]:
    """Return (leaf_ids, handoff_ids, policy_keys, shared_context_paths) referenced in gate_logic."""
    leaf_ids: set[str] = set()
    handoff_ids: set[str] = set()
    policy_keys: set[str] = set()
    sc_paths: set[str] = set()

    def _walk_expr(expr: Mapping[str, Any]) -> None:
        op = expr.get("op")
        if op in {"ALL_OF", "ANY_OF"}:
            for sub in expr.get("operands", []):
                _walk_expr(sub)
        elif op == "NOT":
            _walk_expr(expr["operand"])
        elif op == "LEAF":
            leaf_ids.add(str(expr["leaf_id"]))
            if "compare_leaf_id" in expr:
                leaf_ids.add(str(expr["compare_leaf_id"]))
        elif op == "CALC_VS_POLICY":
            for k in ("leaf_id", "ratio_numerator_leaf_id", "ratio_denominator_leaf_id"):
                if k in expr:
                    leaf_ids.add(str(expr[k]))
            policy_keys.add(str(expr["policy_key"]))
        elif op == "SHARED_CONTEXT":
            sc_paths.add(str(expr["path"]))

    for gate in gate_logic_doc.get("gates", {}).values():
        if "precondition" in gate:
            _walk_expr(gate["precondition"])
        if "pass2_override" in gate:
            handoff_ids.add(str(gate["pass2_override"]["handoff_id"]))
        for branch in gate.get("branches", []):
            if branch.get("emitted_handoff_id"):
                handoff_ids.add(str(branch["emitted_handoff_id"]))
            _walk_expr(branch["when"])

    return leaf_ids, handoff_ids, policy_keys, sc_paths


def _load_topic_artifacts(topic: str) -> dict[str, Any]:
    paths = get_engine_paths()
    tcfg = get_topic(topic)
    idx_path = tcfg.node_index_file
    gl_path = tcfg.gate_logic_file
    desc_path = tcfg.descriptions_file

    node_index = json.loads(idx_path.read_text(encoding="utf-8"))
    gate_logic = json.loads(gl_path.read_text(encoding="utf-8"))
    descriptions = json.loads(desc_path.read_text(encoding="utf-8")) if desc_path.exists() else None
    policy = json.loads(paths.company_policy.read_text(encoding="utf-8"))["company_policy"]
    shared_ctx_schema = json.loads(paths.shared_context_schema.read_text(encoding="utf-8"))
    return {
        "paths": paths,
        "node_index": node_index,
        "gate_logic": gate_logic,
        "descriptions": descriptions,
        "policy": policy,
        "shared_ctx_schema": shared_ctx_schema,
    }


def verify_gate_logic_integrity(
    topic: str,
    *,
    check_descriptions: bool = True,
) -> list[str]:
    """Verify schema conformance and 100% referential integrity for ``topic``."""
    art = _load_topic_artifacts(topic)
    paths = art["paths"]
    node_index = art["node_index"]
    gate_logic = art["gate_logic"]
    policy = art["policy"]
    sc_schema = art["shared_ctx_schema"]
    errors: list[str] = []

    gl_schema = json.loads(paths.gate_logic_schema.read_text(encoding="utf-8"))
    Draft202012Validator(gl_schema).validate(gate_logic)

    active_gates = {
        str(n["node_id"])
        for n in node_index["nodes"]
        if n["status"] == "ACTIVE" and n["node_type"] == "GATE"
    }
    active_handoffs = {
        str(n["node_id"])
        for n in node_index["nodes"]
        if n["status"] == "ACTIVE" and n["node_type"] == "HANDOFF"
    }
    active_leaves = {
        str(l["node_id"]) for l in node_index["leaves"] if l["status"] == "ACTIVE"
    }

    declared_gates = set(gate_logic["gates"].keys())
    if declared_gates != active_gates:
        missing = sorted(active_gates - declared_gates)
        extra = sorted(declared_gates - active_gates)
        errors.append(f"Gate coverage mismatch: missing={missing}, extra={extra}")

    for gid, gspec in gate_logic["gates"].items():
        if gspec["gate_id"] != gid:
            errors.append(f"Gate key '{gid}' does not match gate_id '{gspec['gate_id']}'.")

    leaf_ids, handoff_ids, policy_keys, sc_paths = collect_referenced_symbols(gate_logic)

    for lid in sorted(leaf_ids):
        if lid not in active_leaves:
            errors.append(f"Referenced leaf_id '{lid}' is not ACTIVE in node index.")

    for hid in sorted(handoff_ids):
        if hid not in active_handoffs:
            errors.append(f"Referenced handoff_id '{hid}' is not ACTIVE in node index.")

    for pkey in sorted(policy_keys):
        ok, val = _resolve_dotted(policy, pkey)
        if not ok or _to_decimal(val) is None:
            errors.append(f"Invalid or non-numeric policy_key '{pkey}' in company_policy.json.")

    for spath in sorted(sc_paths):
        parts = spath.split(".")
        if len(parts) != 3 or parts[0] != "shared_context":
            errors.append(f"Malformed SHARED_CONTEXT path: '{spath}'.")
            continue
        sec_props = sc_schema["properties"].get(parts[1], {}).get("properties", {})
        if parts[2] not in sec_props:
            errors.append(f"Unknown SHARED_CONTEXT field '{spath}' in shared_context.schema.json.")

    if check_descriptions:
        desc_doc = art["descriptions"]
        if desc_doc is None:
            errors.append(f"Missing node descriptions file for topic '{topic}'.")
        else:
            desc_schema = json.loads(paths.node_descriptions_schema.read_text(encoding="utf-8"))
            Draft202012Validator(desc_schema).validate(desc_doc)
            desc_nodes = desc_doc["nodes"]
            for ref_id in sorted(leaf_ids | handoff_ids):
                entry = desc_nodes.get(ref_id)
                if entry is None:
                    errors.append(f"Referenced node '{ref_id}' missing from descriptions.")
                elif not isinstance(entry.get("predicate_label"), str) or not entry["predicate_label"].strip():
                    errors.append(f"Referenced node '{ref_id}' must carry a non-null predicate_label.")

    return errors


def _prepare_asc842_federated_input(ex: Mapping[str, Any]) -> dict[str, Any]:
    """Run federated orchestrator to obtain real injected federated_responses for OPA parity."""
    inp = copy.deepcopy(ex["input"])
    inp["shared_context"] = copy.deepcopy(ex["shared_context"])
    if ex["target_entrypoint"] == "federated_asc842":
        fed = compile_federated_proof("asc842", ex["input"], shared_context=ex["shared_context"])
        fed_resps: dict[str, Any] = {}
        for ho in fed["handoff_trace"]:
            port = ho["envelope"]["callee_port"]
            fed_resps[port] = copy.deepcopy(ho["injected_response"])
        inp["federated_responses"] = fed_resps
    enriched, _ = populate_asc842_computed_fields(inp, shared_context=ex["shared_context"])
    return enriched


def verify_conformance_parity(
    topic: str,
    *,
    opa_runner: OPARunner | None = None,
) -> list[ParityCheckResult]:
    """Evaluate gate_logic and live OPA Rego across every conformance example for ``topic``."""
    art = _load_topic_artifacts(topic)
    paths = art["paths"]
    node_index = art["node_index"]
    gate_logic = art["gate_logic"]["gates"]
    policy = art["policy"]
    runner = opa_runner or OPARunner()

    leaf_paths_by_id: dict[str, list[str]] = {
        str(l["node_id"]): [str(l["json_path"])]
        + [str(a["json_path"]) for a in l.get("alias_paths", [])]
        for l in node_index["leaves"]
        if l["status"] == "ACTIVE"
    }

    results: list[ParityCheckResult] = []
    t = topic.strip().lower()

    if t == "asc810":
        ex_dir = get_topic("asc810").conformance_dir_path
        for ex_file in sorted(ex_dir.glob("*.json")):
            ex = json.loads(ex_file.read_text(encoding="utf-8"))
            eid = str(ex["example_id"])
            inp = copy.deepcopy(ex["input"])
            inp["shared_context"] = copy.deepcopy(ex["shared_context"])
            pt = runner.eval_asc810_main_with_proof_trace(inp)["proof_trace"]
            for gid, gtrace in sorted(pt["gates"].items()):
                if gtrace["status"] == "EXPLICITLY_PRUNED":
                    continue
                opa_verdict = str(gtrace["effective_status"])
                gl_verdict = str(
                    evaluate_gate_logic(
                        gate_logic[gid],
                        inp,
                        leaf_paths_by_id=leaf_paths_by_id,
                        policy=policy,
                        shared_context=ex["shared_context"],
                    )
                )
                results.append(
                    ParityCheckResult(
                        topic="asc810",
                        example_id=eid,
                        gate_id=gid,
                        opa_verdict=opa_verdict,
                        gate_logic_verdict=gl_verdict,
                        matched=(opa_verdict == gl_verdict),
                    )
                )
        return results

    if t == "asc805":
        ex_dir = get_topic("asc805").conformance_dir_path
        for ex_file in sorted(ex_dir.glob("*.json")):
            ex = json.loads(ex_file.read_text(encoding="utf-8"))
            eid = str(ex["example_id"])
            inp = copy.deepcopy(ex["input"])
            inp["shared_context"] = copy.deepcopy(ex["shared_context"])
            pt = runner.eval_asc805_main_with_proof_trace(inp)["proof_trace"]
            for gid, gtrace in sorted(pt["gates"].items()):
                if gtrace["status"] == "EXPLICITLY_PRUNED":
                    continue
                opa_verdict = str(gtrace["effective_status"])
                gl_verdict = str(
                    evaluate_gate_logic(
                        gate_logic[gid],
                        inp,
                        leaf_paths_by_id=leaf_paths_by_id,
                        policy=policy,
                        shared_context=ex["shared_context"],
                    )
                )
                results.append(
                    ParityCheckResult(
                        topic="asc805",
                        example_id=eid,
                        gate_id=gid,
                        opa_verdict=opa_verdict,
                        gate_logic_verdict=gl_verdict,
                        matched=(opa_verdict == gl_verdict),
                    )
                )
        return results

    if t == "asc718":
        ex_dir = get_topic("asc718").conformance_dir_path
        for ex_file in sorted(ex_dir.glob("*.json")):
            ex = json.loads(ex_file.read_text(encoding="utf-8"))
            eid = str(ex["example_id"])
            inp = copy.deepcopy(ex["input"])
            inp["shared_context"] = copy.deepcopy(ex["shared_context"])
            pt = runner.eval_asc718_main_with_proof_trace(inp)["proof_trace"]
            for gid, gtrace in sorted(pt["gates"].items()):
                if gtrace["status"] == "EXPLICITLY_PRUNED":
                    continue
                opa_verdict = str(gtrace["effective_status"])
                gl_verdict = str(
                    evaluate_gate_logic(
                        gate_logic[gid],
                        inp,
                        leaf_paths_by_id=leaf_paths_by_id,
                        policy=policy,
                        shared_context=ex["shared_context"],
                    )
                )
                results.append(
                    ParityCheckResult(
                        topic="asc718",
                        example_id=eid,
                        gate_id=gid,
                        opa_verdict=opa_verdict,
                        gate_logic_verdict=gl_verdict,
                        matched=(opa_verdict == gl_verdict),
                    )
                )
        return results

    if t == "asc842":
        ex_dir = paths.engine_root / "examples" / "conformance" / "asc842"
        for ex_file in sorted(ex_dir.glob("*.json")):
            ex = json.loads(ex_file.read_text(encoding="utf-8"))
            eid = str(ex["example_id"])
            inp = _prepare_asc842_federated_input(ex)
            pt = runner.eval_asc842_pipeline_with_proof_trace(inp)["proof_trace"]
            for gid, gtrace in sorted(pt["gates"].items()):
                if gtrace["status"] == "EXPLICITLY_PRUNED":
                    continue
                opa_verdict = str(gtrace["effective_status"])
                gl_verdict = str(
                    evaluate_gate_logic(
                        gate_logic[gid],
                        inp,
                        leaf_paths_by_id=leaf_paths_by_id,
                        policy=policy,
                        shared_context=ex["shared_context"],
                    )
                )
                results.append(
                    ParityCheckResult(
                        topic="asc842",
                        example_id=eid,
                        gate_id=gid,
                        opa_verdict=opa_verdict,
                        gate_logic_verdict=gl_verdict,
                        matched=(opa_verdict == gl_verdict),
                    )
                )
        return results

    if t == "asc606":
        ex_dir = paths.engine_root / "examples" / "conformance"
        for ex_file in sorted(ex_dir.glob("ex*.json")):
            ex = json.loads(ex_file.read_text(encoding="utf-8"))
            eid = str(ex["example_id"])
            ep = str(ex["target_entrypoint"])
            if ep == "pipeline":
                inp, _ = precompute_decimal_steps(ex["input"])
                pt = runner.eval_pipeline_with_proof_trace(inp)["proof_trace"]

                for gid, gtrace in sorted(pt["gates"].items()):
                    gspec = gate_logic[gid]
                    if ep not in gspec["applicable_entrypoints"]:
                        continue
                    if gid in ASC606_HELPER_PREDICATE_SPECS:
                        pkg, kind = ASC606_HELPER_PREDICATE_SPECS[gid]
                        if gtrace["status"] == "EXPLICITLY_PRUNED":
                            gl_v = str(
                                evaluate_gate_logic(
                                    gspec,
                                    inp,
                                    leaf_paths_by_id=leaf_paths_by_id,
                                    policy=policy,
                                )
                            )
                            opa_v = str(gtrace["effective_status"])
                            results.append(
                                ParityCheckResult(
                                    topic="asc606",
                                    example_id=eid,
                                    gate_id=gid,
                                    opa_verdict=opa_v,
                                    gate_logic_verdict=gl_v,
                                    matched=(opa_v == gl_v),
                                )
                            )
                        else:
                            # Live OPA predicate evaluation on the active item(s)
                            items = inp["facts"].get("promised_items", [])
                            for item in items:
                                gl_raw = evaluate_gate_logic(
                                    gspec,
                                    inp,
                                    leaf_paths_by_id=leaf_paths_by_id,
                                    policy=policy,
                                    item_override=item,
                                )
                                if gl_raw == gspec.get("not_applicable_verdict", "PRUNED"):
                                    continue
                                opa_v = str(
                                    runner.eval_query(
                                        f"{pkg}.evaluate(input.item, input.computed, data.company_policy)",
                                        {"item": item, "computed": inp.get("computed", {})},
                                    )
                                )
                                gl_v = str(gl_raw)
                                results.append(
                                    ParityCheckResult(
                                        topic="asc606",
                                        example_id=eid,
                                        gate_id=gid,
                                        opa_verdict=opa_v,
                                        gate_logic_verdict=gl_v,
                                        matched=(opa_v == gl_v),
                                    )
                                )
                        continue

                    if gtrace["status"] == "EXPLICITLY_PRUNED" and gid not in {
                        "ASC606-G012",
                        "ASC606-G015",
                        "ASC606-G022",
                        "ASC606-G024",
                        "ASC606-G026",
                    }:
                        continue
                    if gid == "ASC606-G006":
                        # G006 is evaluated directly in contract_modifications; in pipeline G005 covers distinctness
                        continue

                    opa_v = str(gtrace["effective_status"])
                    gl_v = str(
                        evaluate_gate_logic(
                            gspec,
                            inp,
                            leaf_paths_by_id=leaf_paths_by_id,
                            policy=policy,
                        )
                    )
                    results.append(
                        ParityCheckResult(
                            topic="asc606",
                            example_id=eid,
                            gate_id=gid,
                            opa_verdict=opa_v,
                            gate_logic_verdict=gl_v,
                            matched=(opa_v == gl_v),
                        )
                    )
            elif ep == "contract_modifications":
                inp = copy.deepcopy(ex["input"])
                dec = runner.eval_query(
                    "data.usgaap.asc606.overlays.contract_modifications.decision", inp
                )
                mod_map = {
                    "ASC606-G027": str(dec["treatment"]),
                    "ASC606-G028": str(dec["gate_trace"]["existing_formula"]["effective_status"]),
                    "ASC606-G003": str(dec["gate_trace"]["enforceability"]["effective_status"]),
                    "ASC606-G006": str(dec["gate_trace"]["distinctness"]["effective_status"]),
                    "ASC606-G011": str(dec["gate_trace"]["pricing"]["effective_status"]),
                }
                for gid, opa_v in mod_map.items():
                    gl_v = str(
                        evaluate_gate_logic(
                            gate_logic[gid],
                            inp,
                            leaf_paths_by_id=leaf_paths_by_id,
                            policy=policy,
                        )
                    )
                    results.append(
                        ParityCheckResult(
                            topic="asc606",
                            example_id=eid,
                            gate_id=gid,
                            opa_verdict=opa_v,
                            gate_logic_verdict=gl_v,
                            matched=(opa_v == gl_v),
                        )
                    )
        return results

    raise ValueError(f"Unsupported topic: {topic}")


def _deep_merge_overrides(base: dict[str, Any], overrides: Mapping[str, Any]) -> dict[str, Any]:
    """Merge nested or dotted-key overrides into a deep copy of ``base``."""
    out = copy.deepcopy(base)
    for raw_key, val in overrides.items():
        key = str(raw_key)
        if key.startswith("shared_context."):
            key = key[len("shared_context.") :]
        if "." in key:
            parts = key.split(".")
            cur = out
            for seg in parts[:-1]:
                nxt = cur.get(seg)
                if not isinstance(nxt, dict):
                    nxt = {}
                    cur[seg] = nxt
                cur = nxt
            cur[parts[-1]] = copy.deepcopy(val)
        elif isinstance(val, Mapping) and isinstance(out.get(key), dict):
            out[key] = _deep_merge_overrides(out[key], val)
        else:
            out[key] = copy.deepcopy(val)
    return out


class _DirectLeafPathMap(Mapping[str, str]):
    """Synthetic leaf_id -> /__leaf__/<leaf_id> mapping for draft scenario evaluation."""

    def __init__(self, leaf_ids: set[str]) -> None:
        self._ids = leaf_ids

    def __getitem__(self, key: str) -> str:
        return f"/__leaf__/{key}"

    def __iter__(self):
        return iter(self._ids)

    def __len__(self) -> int:
        return len(self._ids)


def evaluate_draft_gate_outcome(
    gate_edit: Mapping[str, Any],
    *,
    leaf_values: Mapping[str, Any],
    policy: Mapping[str, Any],
    shared_context: Mapping[str, Any] | None = None,
    policy_overrides: Mapping[str, Any] | None = None,
    shared_context_overrides: Mapping[str, Any] | None = None,
) -> tuple[str | None, str | None]:
    """Evaluate a Tier B ``gate_logic_edit`` against leaf-keyed scenario inputs.

    Returns ``(matched_outcome_id, matched_verdict_code)`` using the exact same
    ``Decimal`` and tri-state ``_eval_condition`` engine used for OPA parity checks.
    """
    eff_policy = (
        _deep_merge_overrides(dict(policy), policy_overrides)
        if policy_overrides
        else dict(policy)
    )
    eff_sc = (
        _deep_merge_overrides(dict(shared_context or {}), shared_context_overrides)
        if shared_context_overrides
        else dict(shared_context or {})
    )
    payload: dict[str, Any] = {
        "__leaf__": dict(leaf_values),
        "shared_context": eff_sc,
    }
    leaf_path_map = _DirectLeafPathMap(set(leaf_values.keys()))

    if "precondition" in gate_edit and gate_edit["precondition"] is not None:
        pre_ok = _eval_condition(
            gate_edit["precondition"],
            payload,
            leaf_paths_by_id=leaf_path_map,
            policy=eff_policy,
            shared_context=eff_sc,
        )
        if not pre_ok:
            return "NOT_APPLICABLE", str(gate_edit.get("not_applicable_verdict", "PRUNED"))

    eval_mode = str(gate_edit["evaluation_mode"])
    matched_outcomes: list[tuple[str, str]] = []
    for outcome in gate_edit["outcomes"]:
        if _eval_condition(
            outcome["when"],
            payload,
            leaf_paths_by_id=leaf_path_map,
            policy=eff_policy,
            shared_context=eff_sc,
        ):
            oid = str(outcome["outcome_id"])
            verdict = str(outcome["verdict_code"])
            if eval_mode == "FIRST_MATCH_PRECEDENCE":
                return oid, verdict
            matched_outcomes.append((oid, verdict))

    if eval_mode == "ALL_APPLICABLE":
        if not matched_outcomes:
            return None, None
        return (
            ",".join(o for o, _ in matched_outcomes),
            ",".join(v for _, v in matched_outcomes),
        )
    return None, None

