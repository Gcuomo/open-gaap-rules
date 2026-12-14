"""Deterministic AST-to-Rego v1 Preview Transpiler for ProposalBundle Tier B gate edits.

Compiles declarative ``gate_logic_edit`` ASTs (covering all 7 operators: ``ALL_OF``,
``ANY_OF``, ``NOT``, ``LEAF``, ``CALC_VS_POLICY``, ``SHARED_CONTEXT``, ``ELSE``)
for both active ``ASCxxx-*`` IDs and staged ``DRAFT-*`` IDs into clean, readable
Rego v1 candidate snippets for moderator review.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping

_REG_COMP: dict[str, str] = {
    "EQ": "==",
    "NE": "!=",
    "GT": ">",
    "GTE": ">=",
    "LT": "<",
    "LTE": "<=",
}


def _rego_literal(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if val is None:
        return "null"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, list):
        inner = ", ".join(_rego_literal(v) for v in val)
        return "{" + inner + "}"
    return json.dumps(val)


def _json_path_to_rego(
    json_path: str,
    *,
    scope: str = "CONTRACT",
    quantifier: str | None = None,
    item_collection_path: str | None = None,
) -> tuple[str, str | None]:
    """Convert a schema JSON path (e.g. ``/facts/foo``) to a Rego expression.

    Returns ``(rego_expr, array_binding_prefix)``. When ``quantifier == "ALL"``
    and the path traverses an array ``[]``, returns an ``every`` loop prefix.
    """
    clean = json_path.strip("/")
    if (
        scope == "PER_ITEM"
        and (quantifier is None or quantifier == "CURRENT_ITEM")
        and item_collection_path
    ):
        col_clean = item_collection_path.strip("/") + "[]/"
        if clean.startswith(col_clean):
            sub = clean[len(col_clean) :].replace("/", ".")
            return f"item.{sub}", None

    if "[]" in clean:
        arr_part, _, rest = clean.partition("[]")
        arr_rego = "input." + arr_part.replace("/", ".")
        rest_clean = rest.lstrip("/").replace("/", ".")
        if quantifier == "ALL":
            elem_ref = f"elem.{rest_clean}" if rest_clean else "elem"
            return elem_ref, arr_rego
        elem_ref = f"{arr_rego}[_].{rest_clean}" if rest_clean else f"{arr_rego}[_]"
        return elem_ref, None

    return "input." + clean.replace("/", "."), None


def _leaf_ref(
    leaf_id: str,
    leaf_path_map: Mapping[str, str],
    *,
    scope: str,
    quantifier: str | None,
    item_collection_path: str | None,
) -> tuple[str, str | None]:
    jpath = leaf_path_map.get(leaf_id)
    if not jpath:
        safe = re.sub(r"[^a-zA-Z0-9_]", "_", leaf_id).lower()
        return f"input.facts.{safe}", None
    return _json_path_to_rego(
        jpath,
        scope=scope,
        quantifier=quantifier,
        item_collection_path=item_collection_path,
    )


def _compile_comparison(lhs: str, comparator: str, rhs_val: Any, rhs_is_expr: bool = False) -> str:
    if comparator == "EXISTS":
        if "." in lhs:
            parent, _, key = lhs.rpartition(".")
            return f'object.get({parent}, "{key}", null) != null'
        return f"{lhs} != null"
    if comparator == "IS_NULL":
        if "." in lhs:
            parent, _, key = lhs.rpartition(".")
            return f'object.get({parent}, "{key}", null) == null'
        return f"not {lhs}"
    if comparator == "IS_TRUTHY":
        return f'{lhs} in {{"YES", true}}'
    if comparator == "IS_FALSY":
        return f'{lhs} in {{"NO", false}}'
    if comparator == "IN":
        rhs = str(rhs_val) if rhs_is_expr else _rego_literal(rhs_val)
        return f"{lhs} in {rhs}"
    if comparator == "NOT_IN":
        rhs = str(rhs_val) if rhs_is_expr else _rego_literal(rhs_val)
        return f"not ({lhs} in {rhs})"
    op = _REG_COMP.get(comparator, "==")
    rhs = str(rhs_val) if rhs_is_expr else _rego_literal(rhs_val)
    return f"{lhs} {op} {rhs}"


def _compile_expr_to_disjuncts(
    expr: Mapping[str, Any],
    *,
    leaf_path_map: Mapping[str, str],
    scope: str,
    item_collection_path: str | None,
    helper_defs: list[str],
    helper_counter: list[int],
) -> list[list[str]]:
    """Compile an AST expression into DNF clauses (list of AND-lists of Rego lines)."""
    op = str(expr["op"])

    if op == "ELSE":
        return [[]]

    if op == "LEAF":
        lid = str(expr["leaf_id"])
        quant = expr.get("quantifier")
        lhs, all_arr = _leaf_ref(
            lid,
            leaf_path_map,
            scope=scope,
            quantifier=quant,
            item_collection_path=item_collection_path,
        )
        comp = str(expr["comparator"])
        if "compare_leaf_id" in expr:
            rhs, _ = _leaf_ref(
                str(expr["compare_leaf_id"]),
                leaf_path_map,
                scope=scope,
                quantifier=quant,
                item_collection_path=item_collection_path,
            )
            stmt = _compile_comparison(lhs, comp, rhs, rhs_is_expr=True)
        else:
            stmt = _compile_comparison(lhs, comp, expr.get("value"))

        if all_arr is not None:
            stmt = f"every elem in {all_arr} {{ {stmt} }}"
        return [[stmt]]

    if op == "SHARED_CONTEXT":
        path = str(expr["path"])
        lhs = f"input.{path}" if path.startswith("shared_context.") else f"input.shared_context.{path}"
        stmt = _compile_comparison(lhs, str(expr["comparator"]), expr.get("value"))
        return [[stmt]]

    if op == "CALC_VS_POLICY":
        quant = expr.get("quantifier")
        if "leaf_id" in expr:
            lhs, all_arr = _leaf_ref(
                str(expr["leaf_id"]),
                leaf_path_map,
                scope=scope,
                quantifier=quant,
                item_collection_path=item_collection_path,
            )
        else:
            num_ref, all_arr = _leaf_ref(
                str(expr["ratio_numerator_leaf_id"]),
                leaf_path_map,
                scope=scope,
                quantifier=quant,
                item_collection_path=item_collection_path,
            )
            den_ref, _ = _leaf_ref(
                str(expr["ratio_denominator_leaf_id"]),
                leaf_path_map,
                scope=scope,
                quantifier=quant,
                item_collection_path=item_collection_path,
            )
            lhs = f"({num_ref} / {den_ref})"

        if expr.get("use_abs"):
            lhs = f"abs({lhs})"
        if "scale_factor" in expr:
            lhs = f"({lhs} * {_rego_literal(expr['scale_factor'])})"

        rhs = f"data.company_policy.{expr['policy_key']}"
        if "policy_multiplier" in expr:
            rhs = f"({rhs} * {_rego_literal(expr['policy_multiplier'])})"

        stmt = _compile_comparison(lhs, str(expr["comparator"]), rhs, rhs_is_expr=True)
        if all_arr is not None:
            stmt = f"every elem in {all_arr} {{ {stmt} }}"
        return [[stmt]]

    if op == "ALL_OF":
        clauses: list[list[str]] = [[]]
        for sub in expr["operands"]:
            sub_clauses = _compile_expr_to_disjuncts(
                sub,
                leaf_path_map=leaf_path_map,
                scope=scope,
                item_collection_path=item_collection_path,
                helper_defs=helper_defs,
                helper_counter=helper_counter,
            )
            new_clauses: list[list[str]] = []
            for base in clauses:
                for sc in sub_clauses:
                    new_clauses.append(base + sc)
            clauses = new_clauses
        return clauses

    if op == "ANY_OF":
        out: list[list[str]] = []
        for sub in expr["operands"]:
            out.extend(
                _compile_expr_to_disjuncts(
                    sub,
                    leaf_path_map=leaf_path_map,
                    scope=scope,
                    item_collection_path=item_collection_path,
                    helper_defs=helper_defs,
                    helper_counter=helper_counter,
                )
            )
        return out

    if op == "NOT":
        sub_clauses = _compile_expr_to_disjuncts(
            expr["operand"],
            leaf_path_map=leaf_path_map,
            scope=scope,
            item_collection_path=item_collection_path,
            helper_defs=helper_defs,
            helper_counter=helper_counter,
        )
        if len(sub_clauses) == 1 and len(sub_clauses[0]) == 1:
            return [[f"not ({sub_clauses[0][0]})"]]
        helper_counter[0] += 1
        hname = f"_negated_cond_{helper_counter[0]}"
        for clause in sub_clauses:
            body = "\n".join(f"    {line}" for line in clause) if clause else "    true"
            helper_defs.append(f"{hname} if {{\n{body}\n}}")
        return [[f"not {hname}"]]

    raise ValueError(f"Unsupported gate_logic operator: {op}")


def compile_gate_logic_to_rego(
    gate_edit: Mapping[str, Any],
    *,
    leaf_path_map: Mapping[str, str],
    topic: str,
    rego_module: str | None = None,
    mint_map: Mapping[str, str] | None = None,
) -> str:
    """Transpile a single ``gate_logic_edit`` into a readable Rego v1 candidate snippet."""
    gate_id = str(gate_edit["gate_id"])
    minted_gate_id = (mint_map or {}).get(gate_id, gate_id)
    scope = str(gate_edit.get("scope", "CONTRACT"))
    eval_mode = str(gate_edit["evaluation_mode"])
    col_path = gate_edit.get("item_collection_path")

    slug = re.sub(r"[^a-z0-9_]", "_", minted_gate_id.lower())
    lines: list[str] = [
        f"# Candidate Rego v1 preview for {gate_id}"
        + (f" (dry-run minted: {minted_gate_id})" if minted_gate_id != gate_id else ""),
    ]
    if rego_module:
        lines.append(f"# Target module: {rego_module}")
    lines.extend(
        [
            f"package usgaap.{topic.lower()}.preview_{slug}",
            "",
            "import rego.v1",
            "",
        ]
    )

    helper_defs: list[str] = []
    helper_counter = [0]

    precondition_lines: list[str] = []
    if "precondition" in gate_edit and gate_edit["precondition"] is not None:
        pre_clauses = _compile_expr_to_disjuncts(
            gate_edit["precondition"],
            leaf_path_map=leaf_path_map,
            scope=scope,
            item_collection_path=col_path,
            helper_defs=helper_defs,
            helper_counter=helper_counter,
        )
        if len(pre_clauses) == 1:
            precondition_lines = pre_clauses[0]
        else:
            helper_counter[0] += 1
            hname = f"_precondition_{helper_counter[0]}"
            for clause in pre_clauses:
                body = "\n".join(f"    {line}" for line in clause) if clause else "    true"
                helper_defs.append(f"{hname} if {{\n{body}\n}}")
            precondition_lines = [hname]

    rule_blocks: list[str] = []
    outcomes = gate_edit["outcomes"]

    if eval_mode == "FIRST_MATCH_PRECEDENCE":
        # Emit chained if / else := ... rules using per-outcome match helpers so multi-clause ANY_OF stays valid Rego v1
        match_helpers: list[tuple[str, str, str, str | None]] = []
        for idx, outcome in enumerate(outcomes, start=1):
            oid = str(outcome["outcome_id"])
            verdict = str(outcome["verdict_code"])
            label = str(outcome["label"])
            handoff = outcome.get("emitted_handoff_id")
            when_expr = outcome["when"]

            if when_expr.get("op") == "ELSE":
                match_helpers.append(("__ELSE__", verdict, label, handoff))
                continue

            hname = f"outcome_{idx}_{re.sub(r'[^a-z0-9_]', '_', oid.lower())}"
            clauses = _compile_expr_to_disjuncts(
                when_expr,
                leaf_path_map=leaf_path_map,
                scope=scope,
                item_collection_path=col_path,
                helper_defs=helper_defs,
                helper_counter=helper_counter,
            )
            for clause in clauses:
                all_stmts = precondition_lines + clause
                body = "\n".join(f"    {line}" for line in all_stmts) if all_stmts else "    true"
                helper_defs.append(f"# Outcome: {oid} — {label}\n{hname} if {{\n{body}\n}}")
            match_helpers.append((hname, verdict, label, handoff))

        # Assemble precedence chain
        chain_lines: list[str] = []
        if precondition_lines:
            na = str(gate_edit.get("not_applicable_verdict", "PRUNED"))
            cond_expr = "; ".join(precondition_lines)
            chain_lines.append(f'raw_status := "{na}" if {{ not ({cond_expr}) }}')

        for pos, (hname, verdict, _label, handoff) in enumerate(match_helpers):
            kw = "raw_status" if (pos == 0 and not chain_lines) else "else"
            comment = f"  # emits {handoff}" if handoff else ""
            if hname == "__ELSE__":
                chain_lines.append(f'{kw} := "{verdict}"{comment}')
            else:
                chain_lines.append(f'{kw} := "{verdict}" if {{ {hname} }}{comment}')
        rule_blocks.append("\n".join(chain_lines))
    else:
        # ALL_APPLICABLE: set-building partial rules
        for outcome in outcomes:
            oid = str(outcome["outcome_id"])
            verdict = str(outcome["verdict_code"])
            label = str(outcome["label"])
            clauses = _compile_expr_to_disjuncts(
                outcome["when"],
                leaf_path_map=leaf_path_map,
                scope=scope,
                item_collection_path=col_path,
                helper_defs=helper_defs,
                helper_counter=helper_counter,
            )
            for clause in clauses:
                all_stmts = precondition_lines + clause
                body = "\n".join(f"    {line}" for line in all_stmts) if all_stmts else "    true"
                rule_blocks.append(
                    f'# Outcome: {oid} — {label}\nmatched_verdicts contains "{verdict}" if {{\n{body}\n}}'
                )

    for hdef in helper_defs:
        lines.append(hdef)
        lines.append("")
    for block in rule_blocks:
        lines.append(block)
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def compile_proposal_gate_edits(
    gate_logic_edits: list[Mapping[str, Any]],
    *,
    leaf_path_map: Mapping[str, str],
    topic: str,
    rego_modules: Mapping[str, str] | None = None,
    mint_map: Mapping[str, str] | None = None,
) -> str:
    """Compile all ``gate_logic_edits`` in a Tier B proposal into a single preview string."""
    snippets: list[str] = []
    for edit in gate_logic_edits:
        gid = str(edit["gate_id"])
        snippets.append(
            compile_gate_logic_to_rego(
                edit,
                leaf_path_map=leaf_path_map,
                topic=topic,
                rego_module=(rego_modules or {}).get(gid),
                mint_map=mint_map,
            )
        )
    return "\n".join(snippets).rstrip() + ("\n" if snippets else "")
