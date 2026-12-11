"""CPA Evidence-Gathering Checklist generator introspecting Layer 1 JSON Schemas.

Walks ``facts`` and ``computed`` leaves across ``asc606_contract_core.schema.json``
and ``asc606_mod_primitives.schema.json``, grouping every primitive by
``x-discovery-source`` and highlighting ``TIER_2_QUASI_SUBJECTIVE`` fields.

Usage:
    python -m verifiers.evidence_checklist --schema both --format markdown
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from open_gaap_rules.paths import get_engine_paths

_ENGINE_PATHS = get_engine_paths()
REPO_ROOT = _ENGINE_PATHS.engine_root
CONTRACT_CORE_SCHEMA_PATH = _ENGINE_PATHS.contract_core_schema
MOD_PRIMITIVES_SCHEMA_PATH = _ENGINE_PATHS.mod_primitives_schema

VALID_EPISTEMIC_TIERS: frozenset[str] = frozenset(
    {
        "TIER_1_OBJECTIVE",
        "TIER_2_QUASI_SUBJECTIVE",
        "COMPUTED_DETERMINISTIC",
    }
)

VALID_DISCOVERY_SOURCES: frozenset[str] = frozenset(
    {
        "CONTRACT_TEXT",
        "ERP_CATALOG_OR_BILLING",
        "CREDIT_OR_LEGAL_FILE",
        "ENGINEERING_OR_OPS_INQUIRY",
        "COMPUTED_PYTHON",
    }
)

LEAF_REF_DEFS: frozenset[str] = frozenset(
    {
        "triStateOrLegacyBool",
        "triStateOrLegacyBoolOrNull",
    }
)

SOURCE_DISPLAY_ORDER: tuple[str, ...] = (
    "CONTRACT_TEXT",
    "ERP_CATALOG_OR_BILLING",
    "CREDIT_OR_LEGAL_FILE",
    "ENGINEERING_OR_OPS_INQUIRY",
    "COMPUTED_PYTHON",
)


@dataclass(frozen=True)
class LeafAnnotation:
    """Metadata extracted for a single annotated Layer 1 schema leaf property."""

    schema_name: str
    json_path: str
    property_name: str
    epistemic_tier: str | None
    discovery_source: str | None
    required: bool
    value_kind: str
    description: str
    node_id: str | None = None
    display_order: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _load_leaf_display_orders() -> dict[str, int]:
    """Load optional leaf display_order map from metadata/asc606_node_index.json."""
    index_path = _ENGINE_PATHS.node_index_path
    if not index_path.exists():
        return {}
    doc = json.loads(index_path.read_text(encoding="utf-8"))
    return {
        str(leaf["node_id"]): int(leaf["display_order"])
        for leaf in doc.get("leaves", [])
        if "node_id" in leaf and "display_order" in leaf
    }


def _describe_value_kind(prop_schema: Mapping[str, Any]) -> str:
    ref = prop_schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/$defs/"):
        return ref.split("/")[-1]
    if "enum" in prop_schema:
        return "enum(" + "|".join(str(v) for v in prop_schema["enum"]) + ")"
    ptype = prop_schema.get("type", "any")
    if ptype == "array":
        item_type = prop_schema.get("items", {}).get("type", "any")
        return f"array<{item_type}>"
    if isinstance(ptype, list):
        return "|".join(str(t) for t in ptype)
    return str(ptype)


def _walk_schema_leaves(
    node: Mapping[str, Any],
    defs: Mapping[str, Any],
    *,
    schema_name: str,
    prefix: str,
    out: list[LeafAnnotation],
    display_orders: Mapping[str, int],
) -> None:
    if "$ref" in node:
        ref = str(node["$ref"])
        if ref.startswith("#/$defs/"):
            target_name = ref.split("/")[-1]
            if target_name in LEAF_REF_DEFS:
                return
            _walk_schema_leaves(
                defs[target_name],
                defs,
                schema_name=schema_name,
                prefix=prefix,
                out=out,
                display_orders=display_orders,
            )
        return

    props = node.get("properties")
    if not isinstance(props, Mapping):
        return
    required_set = set(node.get("required", []))

    for prop_name, prop_schema in props.items():
        if not isinstance(prop_schema, Mapping):
            continue
        path = f"{prefix}/{prop_name}"
        ref = prop_schema.get("$ref")
        is_leaf_ref = isinstance(ref, str) and ref.split("/")[-1] in LEAF_REF_DEFS

        if isinstance(ref, str) and not is_leaf_ref:
            _walk_schema_leaves(
                prop_schema,
                defs,
                schema_name=schema_name,
                prefix=path,
                out=out,
                display_orders=display_orders,
            )
        elif prop_schema.get("type") == "object" and "properties" in prop_schema:
            _walk_schema_leaves(
                prop_schema,
                defs,
                schema_name=schema_name,
                prefix=path,
                out=out,
                display_orders=display_orders,
            )
        elif (
            prop_schema.get("type") == "array"
            and isinstance(prop_schema.get("items"), Mapping)
            and (
                "$ref" in prop_schema["items"]
                or prop_schema["items"].get("type") == "object"
            )
        ):
            _walk_schema_leaves(
                prop_schema["items"],
                defs,
                schema_name=schema_name,
                prefix=f"{path}[]",
                out=out,
                display_orders=display_orders,
            )
        else:
            node_id = prop_schema.get("x-node-id")
            out.append(
                LeafAnnotation(
                    schema_name=schema_name,
                    json_path=path,
                    property_name=prop_name,
                    epistemic_tier=prop_schema.get("x-epistemic-tier"),
                    discovery_source=prop_schema.get("x-discovery-source"),
                    required=prop_name in required_set,
                    value_kind=_describe_value_kind(prop_schema),
                    description=str(prop_schema.get("description", "")),
                    node_id=str(node_id) if isinstance(node_id, str) else None,
                    display_order=display_orders.get(str(node_id))
                    if isinstance(node_id, str)
                    else None,
                )
            )


def extract_schema_leaf_annotations(
    schema_path: Path | str,
    *,
    sections: Sequence[str] = ("facts", "computed"),
) -> list[LeafAnnotation]:
    """Extract all leaf annotations under ``sections`` from a Layer 1 JSON Schema."""
    path = Path(schema_path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    defs = doc.get("$defs", {})
    top_props = doc.get("properties", {})
    display_orders = _load_leaf_display_orders()
    leaves: list[LeafAnnotation] = []
    for section in sections:
        if section in top_props:
            _walk_schema_leaves(
                top_props[section],
                defs,
                schema_name=path.name,
                prefix=f"/{section}",
                out=leaves,
                display_orders=display_orders,
            )
    return leaves


def build_grouped_checklist(
    schema_paths: Sequence[Path | str] | None = None,
) -> dict[str, Any]:
    """Group extracted leaf primitives by ``x-discovery-source`` and highlight Tier 2 leaves."""
    paths = (
        list(schema_paths)
        if schema_paths is not None
        else [CONTRACT_CORE_SCHEMA_PATH, MOD_PRIMITIVES_SCHEMA_PATH]
    )
    all_leaves: list[LeafAnnotation] = []
    for sp in paths:
        all_leaves.extend(extract_schema_leaf_annotations(sp))

    groups: dict[str, list[dict[str, Any]]] = {src: [] for src in SOURCE_DISPLAY_ORDER}
    unannotated: list[dict[str, Any]] = []
    tier2_highlights: list[dict[str, Any]] = []

    for leaf in all_leaves:
        entry = leaf.to_dict()
        if (
            leaf.discovery_source not in VALID_DISCOVERY_SOURCES
            or leaf.epistemic_tier not in VALID_EPISTEMIC_TIERS
        ):
            unannotated.append(entry)
            continue
        groups[leaf.discovery_source].append(entry)
        if leaf.epistemic_tier == "TIER_2_QUASI_SUBJECTIVE":
            tier2_highlights.append(entry)

    return {
        "schemas": [Path(p).name for p in paths],
        "total_leaves": len(all_leaves),
        "tier2_quasi_subjective_count": len(tier2_highlights),
        "unannotated_count": len(unannotated),
        "by_discovery_source": groups,
        "tier2_quasi_subjective_highlights": tier2_highlights,
        "unannotated": unannotated,
    }


def render_checklist_markdown(checklist: Mapping[str, Any]) -> str:
    """Render a CPA-ready Markdown Evidence-Gathering Checklist grouped by discovery source."""
    lines: list[str] = [
        "# CPA Evidence-Gathering Checklist (ASC 606 Layer 1 Primitives)",
        "",
        f"- **Schemas:** {', '.join(f'`{s}`' for s in checklist['schemas'])}",
        f"- **Total Annotated Leaves:** `{checklist['total_leaves']}`",
        f"- **Tier 2 Quasi-Subjective Leaves (Require Judgment/UNCLEAR Discipline):** `{checklist['tier2_quasi_subjective_count']}`",
        "",
    ]

    for source in SOURCE_DISPLAY_ORDER:
        items = checklist["by_discovery_source"].get(source, [])
        if not items:
            continue
        t2_count = sum(1 for i in items if i["epistemic_tier"] == "TIER_2_QUASI_SUBJECTIVE")
        lines.append(f"## Source: `{source}` ({len(items)} leaves; {t2_count} Tier 2)")
        lines.append("")
        lines.append("| Node ID | Order | Schema | JSON Path | Tier | Required | Type |")
        lines.append("| :--- | :---: | :--- | :--- | :--- | :---: | :--- |")
        sorted_items = sorted(
            items,
            key=lambda i: (
                i["display_order"] if i.get("display_order") is not None else 999999,
                i["json_path"],
            ),
        )
        for item in sorted_items:
            tier_badge = (
                "**TIER_2_QUASI_SUBJECTIVE**"
                if item["epistemic_tier"] == "TIER_2_QUASI_SUBJECTIVE"
                else f"`{item['epistemic_tier']}`"
            )
            req_str = "Yes" if item["required"] else "No"
            nid_str = f"`{item['node_id']}`" if item.get("node_id") else "—"
            ord_str = str(item["display_order"]) if item.get("display_order") is not None else "—"
            lines.append(
                f"| {nid_str} | {ord_str} | `{item['schema_name']}` | `{item['json_path']}` | {tier_badge} | {req_str} | `{item['value_kind']}` |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_checklist_json(checklist: Mapping[str, Any]) -> str:
    """Serialize the grouped checklist as formatted JSON."""
    return json.dumps(checklist, indent=2)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export a grouped CPA Evidence-Gathering Checklist from Layer 1 JSON Schemas."
    )
    parser.add_argument(
        "--schema",
        default="both",
        choices=["core", "mod", "both"],
        help="Target schema(s) to introspect (default: both).",
    )
    parser.add_argument(
        "--format",
        default="markdown",
        choices=["markdown", "json"],
        help="Output format (default: markdown).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.schema == "core":
        paths = [CONTRACT_CORE_SCHEMA_PATH]
    elif args.schema == "mod":
        paths = [MOD_PRIMITIVES_SCHEMA_PATH]
    else:
        paths = [CONTRACT_CORE_SCHEMA_PATH, MOD_PRIMITIVES_SCHEMA_PATH]

    checklist = build_grouped_checklist(paths)
    if args.format == "json":
        print(render_checklist_json(checklist))
    else:
        print(render_checklist_markdown(checklist))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
