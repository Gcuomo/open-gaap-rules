"""Stage 2 ProposalBundle v1.0.0 Validator & Deterministic Tier A Patch Applier.

Enforces clean-room IP compliance, strict topic isolation, ephemeral ``DRAFT-*``
graph integrity, type/comparator safety, tri-state ``UNCLEAR`` warnings, precedence
reachability, mandatory ``scenario_tests[]`` execution, LLM FSM 30,000-byte ceiling
simulation, dry-run sequential ID minting, and Rego v1 candidate preview generation.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from open_gaap_rules.topics import get_topic, load_topics
from open_gaap_rules.verifiers.gate_logic_compiler import compile_proposal_gate_edits
from open_gaap_rules.verifiers.gate_logic_parity import (
    _resolve_dotted,
    _to_decimal,
    evaluate_draft_gate_outcome,
)
from open_gaap_rules.verifiers.ip_linter import (
    FORBIDDEN_METADATA_TEXT_FIELDS,
    lint_document,
)

LLM_FSM_MAX_BYTES = 30_000

_LLM_EXTRACTOR_STRIP_KEYWORDS: frozenset[str] = frozenset(
    {
        "$schema",
        "$id",
        "title",
        "description",
        "x-epistemic-tier",
        "x-discovery-source",
        "x-node-id",
        "x-superseded-by",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "minLength",
        "maxLength",
        "pattern",
        "format",
        "minItems",
        "maxItems",
    }
)

_LEAF_REF_DEFS: frozenset[str] = frozenset({"triStateOrLegacyBool", "triStateOrLegacyBoolOrNull"})

_COPYRIGHTED_PROSE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "FASB_COPYRIGHT_MARKER",
        re.compile(
            r"(?:FASB\s+Accounting\s+Standards\s+Codification|Financial\s+Accounting\s+Foundation|Copyright\s*(?:©|\(c\))\s*(?:\d{4}\s*)?Financial\s+Accounting)",
            re.IGNORECASE,
        ),
    ),
    (
        "BIG4_PUBLISHER_MARKER",
        re.compile(
            r"\b(?:PwC\s+Viewpoint|Deloitte\s+DART|EY\s+(?:FRD|Financial\s+Reporting\s+Developments)|KPMG\s+(?:Handbook|FRV)|BDO\s+Guide|Grant\s+Thornton\s+Guide)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "VERBATIM_STATUTORY_PHRASING",
        re.compile(
            r"\b(?:An\s+entity\s+shall\s+(?:account\s+for|recognize|measure|disclose|assess|determine|allocate|evaluate|classify|apply)|A\s+(?:lessee|lessor|reporting\s+entity)\s+shall\s+(?:recognize|measure|classify|assess|account\s+for|determine))\b",
            re.IGNORECASE,
        ),
    ),
)

_POINTER_BLIND_CITATION_RE = re.compile(
    r"\b(?:ASC\s+\d{3}(?:-\d{2,3}){1,3}|ASU\s+\d{4}-\d{2}|Topic\s+\d{3}|Subtopic\s+\d{3}-\d{2})\b",
    re.IGNORECASE,
)

_ANY_NODE_ID_RE = re.compile(r"\b(ASC\d{3}|IFRS\d{2})-(R|B|G|L|H)\d{3,4}\b")

_KIND_TO_PREFIX: dict[str, str] = {
    "BRANCH": "B",
    "GATE": "G",
    "HANDOFF": "H",
    "LEAF": "L",
}

_NUMERIC_KINDS: frozenset[str] = frozenset({"INTEGER", "DECIMAL_USD", "DECIMAL_PCT"})


@dataclass
class ValidationIssue:
    """Single error or warning produced during Stage 2 validation."""

    code: str
    path: str
    message: str


@dataclass
class ScenarioTestResult:
    """Result of executing one Tier B ``scenario_tests[]`` case."""

    scenario_id: str
    gate_id: str
    expected_outcome_id: str
    actual_outcome_id: str | None
    expected_verdict_code: str
    actual_verdict_code: str | None
    passed: bool


@dataclass
class ProposalValidationReport:
    """Structured Stage 2 validation result for a ProposalBundle."""

    valid: bool
    proposal_id: str
    tier: str
    topic: str
    errors: list[ValidationIssue] = field(default_factory=list)
    warnings: list[ValidationIssue] = field(default_factory=list)
    checks: dict[str, str] = field(default_factory=dict)
    scenario_results: list[ScenarioTestResult] = field(default_factory=list)
    fsm_projection: dict[str, Any] | None = None
    dry_run_minted_ids: dict[str, str] = field(default_factory=dict)
    rego_preview: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "proposal_id": self.proposal_id,
            "tier": self.tier,
            "topic": self.topic,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "errors": [{"code": e.code, "path": e.path, "message": e.message} for e in self.errors],
            "warnings": [
                {"code": w.code, "path": w.path, "message": w.message} for w in self.warnings
            ],
            "checks": dict(self.checks),
            "scenario_results": [
                {
                    "scenario_id": s.scenario_id,
                    "gate_id": s.gate_id,
                    "expected_outcome_id": s.expected_outcome_id,
                    "actual_outcome_id": s.actual_outcome_id,
                    "expected_verdict_code": s.expected_verdict_code,
                    "actual_verdict_code": s.actual_verdict_code,
                    "passed": s.passed,
                }
                for s in self.scenario_results
            ],
            "fsm_projection": self.fsm_projection,
            "dry_run_minted_ids": dict(self.dry_run_minted_ids),
            "rego_preview": self.rego_preview,
        }

    def to_markdown(self) -> str:
        badge = "PASS" if self.valid else "FAIL"
        lines: list[str] = [
            f"## Proposal Moderation Report — `{badge}`",
            "",
            f"- **Proposal ID:** `{self.proposal_id}`",
            f"- **Tier:** `{self.tier}`",
            f"- **Topic:** `{self.topic}`",
            f"- **Errors:** `{len(self.errors)}` | **Warnings:** `{len(self.warnings)}`",
            "",
            "### Check Summary",
            "",
            "| Check | Status |",
            "| --- | --- |",
        ]
        for cname, cstatus in self.checks.items():
            lines.append(f"| `{cname}` | `{cstatus}` |")

        if self.errors:
            lines.extend(["", "### Errors", ""])
            for e in self.errors:
                lines.append(f"- **`{e.code}`** (`{e.path}`): {e.message}")

        if self.warnings:
            lines.extend(["", "### Warnings", ""])
            for w in self.warnings:
                lines.append(f"- **`{w.code}`** (`{w.path}`): {w.message}")

        if self.scenario_results:
            lines.extend(
                [
                    "",
                    "### Scenario Test Results",
                    "",
                    "| Scenario | Gate | Expected | Actual | Result |",
                    "| --- | --- | --- | --- | --- |",
                ]
            )
            for s in self.scenario_results:
                res = "PASS" if s.passed else "FAIL"
                exp = f"`{s.expected_outcome_id}` / `{s.expected_verdict_code}`"
                act = f"`{s.actual_outcome_id}` / `{s.actual_verdict_code}`"
                lines.append(f"| `{s.scenario_id}` | `{s.gate_id}` | {exp} | {act} | `{res}` |")

        if self.fsm_projection:
            fp = self.fsm_projection
            lines.extend(
                [
                    "",
                    "### LLM FSM Schema Projection",
                    "",
                    f"- **Core Schema:** `{fp['core_schema']}`",
                    f"- **Baseline Projected Bytes:** `{fp['base_bytes']:,}` B",
                    f"- **Proposed Projected Bytes:** `{fp['projected_bytes']:,}` B (`{fp['delta_bytes']:+,}` B)",
                    f"- **FSM Ceiling:** `{fp['max_bytes']:,}` B (`{'OK' if fp['within_ceiling'] else 'EXCEEDED'}`)",
                ]
            )

        if self.dry_run_minted_ids:
            lines.extend(
                [
                    "",
                    "### Dry-Run Sequential ID Preview",
                    "",
                    "| Draft ID | Projected Permanent ID |",
                    "| --- | --- |",
                ]
            )
            for did, pid in self.dry_run_minted_ids.items():
                lines.append(f"| `{did}` | `{pid}` |")

        if self.rego_preview:
            lines.extend(
                [
                    "",
                    "### Candidate Rego v1 Preview",
                    "",
                    "```rego",
                    self.rego_preview.rstrip(),
                    "```",
                ]
            )

        return "\n".join(lines).rstrip() + "\n"


def _strip_extractor_keywords(node: Any, *, inside_properties: bool = False) -> Any:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            if not inside_properties and k in _LLM_EXTRACTOR_STRIP_KEYWORDS:
                continue
            if k == "properties" and isinstance(v, dict):
                out[k] = {
                    prop_name: _strip_extractor_keywords(prop_schema, inside_properties=False)
                    for prop_name, prop_schema in v.items()
                }
            else:
                out[k] = _strip_extractor_keywords(v, inside_properties=False)
        return out
    if isinstance(node, list):
        return [_strip_extractor_keywords(item, inside_properties=False) for item in node]
    return node


def _collect_refs(node: Any, out: set[str]) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/"):
            out.add(ref.split("/")[-1])
        for v in node.values():
            _collect_refs(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_refs(item, out)


def project_schema_for_llm_fsm(schema_doc: Mapping[str, Any]) -> dict[str, Any]:
    """Mirror ``gaap-eval-harness`` LLM extractor schema projection for byte-ceiling checks."""
    projected = copy.deepcopy(dict(schema_doc))
    props = projected.get("properties")
    if isinstance(props, dict):
        props.pop("resolved_judgments", None)
        comp = props.get("computed")
        if isinstance(comp, dict) and isinstance(comp.get("properties"), dict):
            req_comp = set(comp.get("required", []))
            comp["properties"] = {
                k: v for k, v in comp["properties"].items() if k in req_comp
            }
    req = projected.get("required")
    if isinstance(req, list) and "resolved_judgments" in req:
        projected["required"] = [r for r in req if r != "resolved_judgments"]

    defs = projected.get("$defs")
    if isinstance(defs, dict):
        if "triStateOrLegacyBool" in defs:
            defs["triStateOrLegacyBool"] = {
                "type": "string",
                "enum": ["YES", "NO", "UNCLEAR"],
            }
        if "triStateOrLegacyBoolOrNull" in defs:
            defs["triStateOrLegacyBoolOrNull"] = {
                "type": ["string", "null"],
                "enum": ["YES", "NO", "UNCLEAR", None],
            }

    projected = _strip_extractor_keywords(projected)

    # Reachability-prune $defs
    defs = projected.get("$defs")
    if isinstance(defs, dict):
        root_without_defs = {k: v for k, v in projected.items() if k != "$defs"}
        reachable: set[str] = set()
        frontier: set[str] = set()
        _collect_refs(root_without_defs, frontier)
        while frontier:
            name = frontier.pop()
            if name in reachable or name not in defs:
                continue
            reachable.add(name)
            _collect_refs(defs[name], frontier)
        projected["$defs"] = {k: v for k, v in defs.items() if k in reachable}

    return projected


def _value_schema_to_json_schema(vs: Mapping[str, Any]) -> dict[str, Any]:
    kind = str(vs["kind"])
    nullable = bool(vs.get("nullable", False))
    if kind == "TRI_STATE":
        return {
            "$ref": "#/$defs/triStateOrLegacyBoolOrNull"
            if nullable
            else "#/$defs/triStateOrLegacyBool"
        }
    if kind == "ENUM":
        enums = list(vs.get("enum_values", []))
        if nullable and None not in enums:
            return {"type": ["string", "null"], "enum": enums + [None]}
        return {"type": "string", "enum": enums}
    if kind == "BOOLEAN":
        return {"type": ["boolean", "null"] if nullable else "boolean"}
    if kind == "INTEGER":
        return {"type": ["integer", "null"] if nullable else "integer"}
    if kind in {"DECIMAL_USD", "DECIMAL_PCT"}:
        return {"type": ["number", "null"] if nullable else "number"}
    if kind == "DATE":
        return {"type": ["string", "null"] if nullable else "string", "format": "date"}
    return {"type": ["string", "null"] if nullable else "string"}


def _is_leaf_globally_required(schema_doc: Mapping[str, Any], json_path: str) -> bool:
    """Return True iff every ancestor object along ``json_path`` AND the leaf itself are required."""
    defs = schema_doc.get("$defs", {})
    segments = [s for s in json_path.strip("/").split("/") if s]
    if not segments:
        return False
    node: Mapping[str, Any] = schema_doc
    for seg in segments[:-1]:
        is_arr = seg.endswith("[]")
        key = seg[:-2] if is_arr else seg
        if "$ref" in node:
            node = defs.get(str(node["$ref"]).split("/")[-1], {})
        if key not in node.get("required", []):
            return False
        node = node.get("properties", {}).get(key, {})
        if is_arr:
            node = node.get("items", {})
        if "$ref" in node:
            node = defs.get(str(node["$ref"]).split("/")[-1], {})
    leaf_key = segments[-1].replace("[]", "")
    return leaf_key in node.get("required", [])


def _extract_leaf_value_schema(schema_doc: Mapping[str, Any], json_path: str) -> dict[str, Any]:
    defs = schema_doc.get("$defs", {})
    segments = [s for s in json_path.strip("/").split("/") if s]
    node: Mapping[str, Any] = schema_doc
    prop_name = segments[-1].replace("[]", "") if segments else ""

    for seg in segments:
        is_arr = seg.endswith("[]")
        key = seg[:-2] if is_arr else seg
        if "$ref" in node:
            node = defs.get(str(node["$ref"]).split("/")[-1], {})
        props = node.get("properties", {})
        if key not in props:
            return {"kind": "STRING", "nullable": True}
        node = props[key]
        if is_arr:
            node = node.get("items", {})
        if "$ref" in node:
            ref_name = str(node["$ref"]).split("/")[-1]
            if ref_name in _LEAF_REF_DEFS:
                return {
                    "kind": "TRI_STATE",
                    "nullable": ref_name == "triStateOrLegacyBoolOrNull",
                    "enum_values": ["YES", "NO", "UNCLEAR"],
                }
            node = defs.get(ref_name, {})

    raw_type = node.get("type")
    if isinstance(raw_type, list):
        nullable = "null" in raw_type
        base = next((str(t) for t in raw_type if t != "null"), "string")
    else:
        nullable = False
        base = str(raw_type or "string")

    enums = [e for e in (node.get("enum") or []) if e is not None]
    if enums:
        if set(enums) == {"YES", "NO", "UNCLEAR"}:
            return {"kind": "TRI_STATE", "nullable": nullable, "enum_values": ["YES", "NO", "UNCLEAR"]}
        return {"kind": "ENUM", "nullable": nullable, "enum_values": enums}
    if base == "boolean":
        return {"kind": "BOOLEAN", "nullable": nullable}
    if base == "integer":
        return {"kind": "INTEGER", "nullable": nullable}
    if base == "number":
        lname = prop_name.lower()
        if any(k in lname for k in ("_pct", "_ratio", "_rate", "_multiplier")):
            return {"kind": "DECIMAL_PCT", "nullable": nullable}
        return {"kind": "DECIMAL_USD", "nullable": nullable}
    if base == "string" and (prop_name.lower().endswith("_date") or prop_name.lower() == "as_of_date"):
        return {"kind": "DATE", "nullable": nullable}
    return {"kind": "STRING", "nullable": nullable}


def _collect_existing_schema_keys(schema_doc: Mapping[str, Any]) -> set[str]:
    keys: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            props = node.get("properties")
            if isinstance(props, dict):
                for k, v in props.items():
                    keys.add(str(k))
                    _walk(v)
            for k, v in node.items():
                if k != "properties":
                    _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(schema_doc)
    return keys


def _scan_text_clean_room(
    text: str,
    *,
    path: str,
    pointer_blind: bool = False,
) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    for code, pat in _COPYRIGHTED_PROSE_PATTERNS:
        m = pat.search(text)
        if m:
            issues.append(
                ValidationIssue(
                    code=f"IP_LINT_{code}",
                    path=path,
                    message=f"Clean-room violation ({code}): disallowed copyrighted/statutory phrasing '{m.group(0)}'.",
                )
            )
    if pointer_blind:
        m = _POINTER_BLIND_CITATION_RE.search(text)
        if m:
            issues.append(
                ValidationIssue(
                    code="IP_LINT_POINTER_BLIND_VIOLATION",
                    path=path,
                    message=f"Pointer-blind node description must not embed FASB ASC/ASU citations ('{m.group(0)}').",
                )
            )
    return issues


def _scan_forbidden_metadata_keys(obj: Any, path: str = "$") -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            cpath = f"{path}.{k}"
            if k in FORBIDDEN_METADATA_TEXT_FIELDS and v not in (None, "", [], {}):
                issues.append(
                    ValidationIssue(
                        code="IP_LINT_FORBIDDEN_FIELD",
                        path=cpath,
                        message=f"Forbidden inline text field '{k}' is not permitted in ProposalBundle.",
                    )
                )
            issues.extend(_scan_forbidden_metadata_keys(v, cpath))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            issues.extend(_scan_forbidden_metadata_keys(item, f"{path}[{idx}]"))
    return issues


def _check_topic_prefix(node_id: str, expected_prefix: str, path: str) -> ValidationIssue | None:
    if node_id.startswith("DRAFT-"):
        return None
    m = _ANY_NODE_ID_RE.fullmatch(node_id)
    if m and m.group(1) != expected_prefix:
        return ValidationIssue(
            code="CROSS_TOPIC_REFERENCE",
            path=path,
            message=(
                f"Direct reference to '{node_id}' violates strict topic isolation for '{expected_prefix}'. "
                "Use an existing palette_catalog.handoff_ports entry or submit an escalation_requests "
                "item with request_type='NEW_HANDOFF_PORT'."
            ),
        )
    return None


def _is_value_compatible(val: Any, vs: Mapping[str, Any]) -> bool:
    kind = str(vs["kind"])
    nullable = bool(vs.get("nullable", False))
    if val is None:
        return nullable
    if kind == "TRI_STATE":
        return (isinstance(val, str) and val in {"YES", "NO", "UNCLEAR"}) or isinstance(val, bool)
    if kind == "ENUM":
        return val in set(vs.get("enum_values", []))
    if kind == "BOOLEAN":
        return isinstance(val, bool)
    if kind == "INTEGER":
        return isinstance(val, int) and not isinstance(val, bool)
    if kind in {"DECIMAL_USD", "DECIMAL_PCT"}:
        return _to_decimal(val) is not None
    if kind in {"STRING", "DATE"}:
        return isinstance(val, str)
    return True


def _get_head_git_sha(repo_root: Path) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except OSError:
        return None
    return None


def _get_current_manifest_sha256(repo_root: Path, topic: str) -> str | None:
    bundle_dir = repo_root / "dist" / f"{topic}-bundle"
    manifest_path = bundle_dir / "tree_manifest.json"
    if manifest_path.exists():
        return hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    meta_path = bundle_dir / "bundle_meta.json"
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            sha = meta.get("manifest_sha256")
            if isinstance(sha, str) and len(sha) == 64:
                return sha
        except (OSError, json.JSONDecodeError):
            pass
    return None


def _canonical_expr(expr: Mapping[str, Any]) -> str:
    return json.dumps(expr, sort_keys=True, separators=(",", ":"))


def _build_next_kb_id(node_id: str, knowledge_general_dir: Path) -> str:
    prefix = f"KB-{node_id}-GENERAL-"
    max_seq = 0
    if knowledge_general_dir.exists():
        for p in knowledge_general_dir.glob(f"{prefix}*.json"):
            stem = p.stem
            suffix = stem[len(prefix) :]
            if suffix.isdigit():
                max_seq = max(max_seq, int(suffix))
    return f"{prefix}{max_seq + 1:02d}"


def _inject_draft_leaf_into_core(
    core_schema: dict[str, Any],
    leaf: Mapping[str, Any],
) -> None:
    schema_key = str(leaf["schema_key"])
    prop_def = _value_schema_to_json_schema(leaf["value_schema"])
    prop_def["description"] = str(leaf["what_it_is"])
    prop_def["x-epistemic-tier"] = str(leaf["epistemic_tier"])
    prop_def["x-discovery-source"] = str(leaf["discovery_source"])
    prop_def["x-node-id"] = str(leaf["draft_id"])

    parent_path = str(leaf.get("parent_json_path") or "/facts").strip("/")
    segments = [s for s in parent_path.split("/") if s]
    cur: dict[str, Any] = core_schema
    for seg in segments:
        is_arr = seg.endswith("[]")
        key = seg[:-2] if is_arr else seg
        props = cur.setdefault("properties", {})
        if key not in props or not isinstance(props[key], dict):
            props[key] = (
                {"type": "array", "items": {"type": "object", "properties": {}}}
                if is_arr
                else {"type": "object", "properties": {}}
            )
        nxt = props[key]
        if "$ref" in nxt:
            ref_name = str(nxt["$ref"]).split("/")[-1]
            nxt = core_schema.get("$defs", {}).get(ref_name, nxt)
        if is_arr:
            nxt = nxt.setdefault("items", {"type": "object", "properties": {}})
            if "$ref" in nxt:
                ref_name = str(nxt["$ref"]).split("/")[-1]
                nxt = core_schema.get("$defs", {}).get(ref_name, nxt)
        cur = nxt
    cur.setdefault("properties", {})[schema_key] = prop_def


def validate_proposal_bundle(
    bundle: Mapping[str, Any],
    repo_root: Path | str,
) -> ProposalValidationReport:
    """Run all Stage 2 validation checks on a ``ProposalBundle`` dict."""
    root = Path(repo_root).resolve()
    proposal_id = str(bundle.get("proposal_id", "<unknown>"))
    tier = str(bundle.get("tier", "<unknown>"))
    topic = str(bundle.get("topic", "<unknown>")).lower()

    report = ProposalValidationReport(
        valid=False,
        proposal_id=proposal_id,
        tier=tier,
        topic=topic,
    )

    # Explicit early diagnostic for malformed EDIT_DESCRIPTION_FIELD paths (e.g. /description/...)
    if isinstance(bundle.get("tier_a_patches"), list):
        for idx, patch in enumerate(bundle["tier_a_patches"]):
            if isinstance(patch, Mapping) and patch.get("patch_type") == "EDIT_DESCRIPTION_FIELD":
                fld = patch.get("field")
                if isinstance(fld, str) and ("/" in fld or fld.startswith("description.")):
                    report.errors.append(
                        ValidationIssue(
                            code="MALFORMED_DESCRIPTION_FIELD",
                            path=f"$.tier_a_patches[{idx}].field",
                            message=(
                                f"Malformed description field '{fld}'. Use flat field name "
                                "(display_label, predicate_label, what_it_is, why_it_matters, or goal) "
                                "without '/description/' wrapper segments."
                            ),
                        )
                    )

    # 1. Strict JSON Schema validation
    pb_schema = json.loads(
        (root / "schemas" / "proposal_bundle.schema.json").read_text(encoding="utf-8")
    )
    validator = Draft202012Validator(pb_schema)
    schema_errors = sorted(validator.iter_errors(bundle), key=lambda e: list(e.absolute_path))
    for err in schema_errors:
        loc = "$" + "".join(
            f"[{p}]" if isinstance(p, int) else f".{p}" for p in err.absolute_path
        )
        report.errors.append(
            ValidationIssue(
                code="SCHEMA_VALIDATION_ERROR",
                path=loc,
                message=err.message,
            )
        )
    report.checks["schema_validation"] = "FAIL" if schema_errors else "PASS"

    # Resolve active topic config from governance/topics.json
    active_topics_by_id = {cfg.id: cfg for cfg in load_topics(status="active", repo_root=root)}
    if topic not in active_topics_by_id:
        report.errors.append(
            ValidationIssue(
                code="INACTIVE_OR_UNKNOWN_TOPIC",
                path="$.topic",
                message=(
                    f"Topic '{topic}' is not an active topic in governance/topics.json "
                    f"(active topics: {sorted(active_topics_by_id.keys())})."
                ),
            )
        )
        report.valid = False
        return report

    if tier not in {"TIER_A_TEXT_PATCH", "TIER_B_STRUCTURAL"}:
        report.valid = False
        return report

    topic_cfg = active_topics_by_id[topic]
    expected_prefix = topic_cfg.namespace

    # Load repo metadata & runtime artifacts via topic registry
    idx_path = topic_cfg.node_index_file
    desc_path = topic_cfg.descriptions_file
    gl_path = topic_cfg.gate_logic_file
    node_index = json.loads(idx_path.read_text(encoding="utf-8"))
    descriptions = json.loads(desc_path.read_text(encoding="utf-8"))
    gate_logic_doc = json.loads(gl_path.read_text(encoding="utf-8"))
    policy = json.loads((root / "data" / "company_policy.json").read_text(encoding="utf-8"))[
        "company_policy"
    ]
    sc_schema = json.loads(
        (root / "schemas" / "shared_context.schema.json").read_text(encoding="utf-8")
    )
    kb_schema = json.loads(
        (root / "schemas" / "knowledge_card.schema.json").read_text(encoding="utf-8")
    )

    schema_docs: dict[str, dict[str, Any]] = {}
    existing_schema_keys: set[str] = set()
    core_name = topic_cfg.core_schema_file.name
    topic_schema_files = {core_name} | {p.name for p in topic_cfg.schema_files} | {
        str(leaf["schema_file"]) for leaf in node_index.get("leaves", []) if leaf.get("schema_file")
    }
    for sname in sorted(topic_schema_files):
        spath = root / "schemas" / sname
        if spath.exists():
            sdoc = json.loads(spath.read_text(encoding="utf-8"))
            schema_docs[sname] = sdoc
            existing_schema_keys |= _collect_existing_schema_keys(sdoc)

    active_nodes: dict[str, dict[str, Any]] = {
        str(n["node_id"]): n for n in node_index["nodes"] if n["status"] == "ACTIVE"
    }
    active_leaves: dict[str, dict[str, Any]] = {
        str(l["node_id"]): l for l in node_index["leaves"] if l["status"] == "ACTIVE"
    }
    all_active_ids: set[str] = set(active_nodes.keys()) | set(active_leaves.keys())

    # Build active leaf value_schema, required set & json_path maps
    leaf_value_schemas: dict[str, dict[str, Any]] = {}
    leaf_path_map: dict[str, str] = {}
    required_leaf_ids: set[str] = set()
    for lid, leaf in active_leaves.items():
        jpath = str(leaf["json_path"])
        leaf_path_map[lid] = jpath
        sfile = str(leaf["schema_file"])
        sdoc = schema_docs.get(sfile)
        if sdoc is None:
            sdoc = json.loads((root / "schemas" / sfile).read_text(encoding="utf-8"))
            schema_docs[sfile] = sdoc
        vs = _extract_leaf_value_schema(sdoc, jpath)
        is_req = _is_leaf_globally_required(sdoc, jpath)
        vs["required"] = is_req
        leaf_value_schemas[lid] = vs
        if is_req:
            required_leaf_ids.add(lid)

    # 2. Freshness check (base_engine_git_sha + base_manifest_sha256)
    freshness_warned = False
    head_sha = _get_head_git_sha(root)
    base_sha = str(bundle.get("base_engine_git_sha", ""))
    if head_sha and base_sha and not head_sha.startswith(base_sha):
        freshness_warned = True
        report.warnings.append(
            ValidationIssue(
                code="STALE_ENGINE_GIT_SHA",
                path="$.base_engine_git_sha",
                message=f"Proposal targets engine SHA '{base_sha}', but current HEAD is '{head_sha[:12]}'.",
            )
        )
    cur_manifest_sha = _get_current_manifest_sha256(root, topic)
    base_manifest_sha = str(bundle.get("base_manifest_sha256", ""))
    if cur_manifest_sha and base_manifest_sha and cur_manifest_sha != base_manifest_sha:
        freshness_warned = True
        report.warnings.append(
            ValidationIssue(
                code="STALE_MANIFEST_SHA256",
                path="$.base_manifest_sha256",
                message=(
                    f"Proposal targets manifest SHA '{base_manifest_sha[:12]}...', "
                    f"but current {topic} manifest is '{cur_manifest_sha[:12]}...'."
                ),
            )
        )
    report.checks["freshness"] = "WARN" if freshness_warned else "PASS"

    # 3. Clean-room IP lint across all text fields & forbidden metadata keys
    ip_errors_before = len(report.errors)
    report.errors.extend(_scan_forbidden_metadata_keys(bundle))
    for top_field in ("summary", "rationale"):
        val = bundle.get(top_field)
        if isinstance(val, str):
            report.errors.extend(_scan_text_clean_room(val, path=f"$.{top_field}"))
    if isinstance(bundle.get("authority_pointers"), list):
        for idx, ptr in enumerate(bundle["authority_pointers"]):
            if isinstance(ptr, str):
                report.errors.extend(
                    _scan_text_clean_room(ptr, path=f"$.authority_pointers[{idx}]")
                )

    # 4 & 5 (Tier A path)
    if tier == "TIER_A_TEXT_PATCH":
        patches = bundle.get("tier_a_patches") or []
        ref_errors_before = len(report.errors)
        iso_errors_before = len(report.errors)
        desc_nodes = descriptions.get("nodes", {})
        kb_dir = root / "knowledge" / "general"

        for idx, patch in enumerate(patches):
            if not isinstance(patch, Mapping):
                continue
            ppath = f"$.tier_a_patches[{idx}]"
            ptype = patch.get("patch_type")

            if ptype == "EDIT_DESCRIPTION_FIELD":
                nid = str(patch.get("node_id", ""))
                cross = _check_topic_prefix(nid, expected_prefix, f"{ppath}.node_id")
                if cross:
                    report.errors.append(cross)
                elif nid not in all_active_ids:
                    report.errors.append(
                        ValidationIssue(
                            code="UNKNOWN_NODE_ID",
                            path=f"{ppath}.node_id",
                            message=f"Node '{nid}' is not ACTIVE in metadata/{topic}_node_index.json.",
                        )
                    )
                elif nid not in desc_nodes:
                    report.errors.append(
                        ValidationIssue(
                            code="MISSING_DESCRIPTION_ENTRY",
                            path=f"{ppath}.node_id",
                            message=f"Node '{nid}' does not exist in metadata/{topic}_descriptions.json.",
                        )
                    )
                new_val = patch.get("new_value")
                if isinstance(new_val, str):
                    report.errors.extend(
                        _scan_text_clean_room(
                            new_val, path=f"{ppath}.new_value", pointer_blind=True
                        )
                    )

            elif ptype == "EDIT_KNOWLEDGE_CARD_FIELD":
                kb_id = str(patch.get("kb_id", ""))
                kb_path = kb_dir / f"{kb_id}.json"
                if not kb_path.exists():
                    report.errors.append(
                        ValidationIssue(
                            code="UNKNOWN_KB_ID",
                            path=f"{ppath}.kb_id",
                            message=f"Knowledge card '{kb_id}' does not exist under knowledge/general/.",
                        )
                    )
                else:
                    existing_card = json.loads(kb_path.read_text(encoding="utf-8"))
                    card_nid = str(existing_card.get("node_id", ""))
                    cross = _check_topic_prefix(card_nid, expected_prefix, f"{ppath}.kb_id")
                    if cross:
                        report.errors.append(cross)
                    updated_card = copy.deepcopy(existing_card)
                    fld = str(patch.get("field", ""))
                    updated_card[fld] = copy.deepcopy(patch.get("new_value"))
                    for v in lint_document(updated_card, source=f"{ppath}"):
                        report.errors.append(
                            ValidationIssue(code=v.code, path=v.path, message=v.message)
                        )
                    for serr in Draft202012Validator(kb_schema).iter_errors(updated_card):
                        report.errors.append(
                            ValidationIssue(
                                code="KB_CARD_SCHEMA_ERROR",
                                path=f"{ppath}.new_value",
                                message=serr.message,
                            )
                        )
                nv = patch.get("new_value")
                if isinstance(nv, str):
                    report.errors.extend(_scan_text_clean_room(nv, path=f"{ppath}.new_value"))
                elif isinstance(nv, list):
                    for j, item in enumerate(nv):
                        if isinstance(item, str):
                            report.errors.extend(
                                _scan_text_clean_room(item, path=f"{ppath}.new_value[{j}]")
                            )

            elif ptype == "ADD_KNOWLEDGE_CARD":
                nid = str(patch.get("node_id", ""))
                cross = _check_topic_prefix(nid, expected_prefix, f"{ppath}.node_id")
                if cross:
                    report.errors.append(cross)
                elif nid not in all_active_ids:
                    report.errors.append(
                        ValidationIssue(
                            code="UNKNOWN_NODE_ID",
                            path=f"{ppath}.node_id",
                            message=f"Node '{nid}' is not ACTIVE in metadata/{topic}_node_index.json.",
                        )
                    )
                card_in = patch.get("card")
                if isinstance(card_in, Mapping):
                    kb_id = str(card_in.get("kb_id") or _build_next_kb_id(nid, kb_dir))
                    if (kb_dir / f"{kb_id}.json").exists():
                        report.errors.append(
                            ValidationIssue(
                                code="DUPLICATE_KB_ID",
                                path=f"{ppath}.card.kb_id",
                                message=f"Knowledge card '{kb_id}' already exists.",
                            )
                        )
                    if not kb_id.startswith(f"KB-{nid}-"):
                        report.errors.append(
                            ValidationIssue(
                                code="KB_ID_NODE_MISMATCH",
                                path=f"{ppath}.card.kb_id",
                                message=f"kb_id '{kb_id}' must start with 'KB-{nid}-'.",
                            )
                        )
                    materialized = {
                        "kb_id": kb_id,
                        "node_id": nid,
                        "industry_scope": card_in.get("industry_scope"),
                        "entry_type": card_in.get("entry_type"),
                        "title": card_in.get("title"),
                        "human_discovery_playbook": card_in.get("human_discovery_playbook"),
                        "agent_prompt_hint": card_in.get("agent_prompt_hint"),
                        "common_traps": card_in.get("common_traps"),
                        "ip_provenance": card_in.get("ip_provenance"),
                        "status": "ACTIVE",
                    }
                    if "sec_staff_pointers" in card_in:
                        materialized["sec_staff_pointers"] = card_in["sec_staff_pointers"]
                    for v in lint_document(materialized, source=f"{ppath}.card"):
                        report.errors.append(
                            ValidationIssue(code=v.code, path=v.path, message=v.message)
                        )
                    for serr in Draft202012Validator(kb_schema).iter_errors(materialized):
                        report.errors.append(
                            ValidationIssue(
                                code="KB_CARD_SCHEMA_ERROR",
                                path=f"{ppath}.card",
                                message=serr.message,
                            )
                        )
                    for fld_name in ("title", "agent_prompt_hint"):
                        txt = card_in.get(fld_name)
                        if isinstance(txt, str):
                            report.errors.extend(
                                _scan_text_clean_room(txt, path=f"{ppath}.card.{fld_name}")
                            )
                    for list_fld in ("human_discovery_playbook", "common_traps"):
                        arr = card_in.get(list_fld)
                        if isinstance(arr, list):
                            for j, txt in enumerate(arr):
                                if isinstance(txt, str):
                                    report.errors.extend(
                                        _scan_text_clean_room(
                                            txt, path=f"{ppath}.card.{list_fld}[{j}]"
                                        )
                                    )

        has_ip_err = any(
            e.code.startswith("IP_LINT_") or "PROVENANCE" in e.code or "FORBIDDEN" in e.code
            for e in report.errors[ip_errors_before:]
        )
        has_iso_err = any(e.code == "CROSS_TOPIC_REFERENCE" for e in report.errors[iso_errors_before:])
        has_ref_err = any(
            e.code in {"UNKNOWN_NODE_ID", "MISSING_DESCRIPTION_ENTRY", "UNKNOWN_KB_ID", "DUPLICATE_KB_ID", "KB_ID_NODE_MISMATCH", "MALFORMED_DESCRIPTION_FIELD"}
            for e in report.errors[ref_errors_before:]
        )
        report.checks["ip_linter"] = "FAIL" if has_ip_err else "PASS"
        report.checks["topic_isolation"] = "FAIL" if has_iso_err else "PASS"
        report.checks["referential_integrity"] = "FAIL" if has_ref_err else "PASS"
        report.valid = len(report.errors) == 0
        return report

    # =========================================================================
    # TIER B STRUCTURAL CHECKS (Checks 4–12)
    # =========================================================================
    tb = bundle.get("tier_b_changes") or {}
    draft_nodes: list[Mapping[str, Any]] = list(tb.get("draft_nodes") or [])
    gate_logic_edits: list[Mapping[str, Any]] = list(tb.get("gate_logic_edits") or [])
    contagion_edits: list[Mapping[str, Any]] = list(tb.get("contagion_spec_edits") or [])
    lifecycle_edits: list[Mapping[str, Any]] = list(tb.get("lifecycle_edits") or [])
    scenario_tests: list[Mapping[str, Any]] = list(tb.get("scenario_tests") or [])

    # 6. Ephemeral DRAFT-* integrity + clean-room scan on draft_nodes
    draft_by_id: dict[str, Mapping[str, Any]] = {}
    seen_draft_schema_keys: set[str] = set()
    draft_err_start = len(report.errors)

    for idx, dn in enumerate(draft_nodes):
        dpath = f"$.tier_b_changes.draft_nodes[{idx}]"
        did = str(dn.get("draft_id", ""))
        kind = str(dn.get("kind", ""))
        expected_letter = _KIND_TO_PREFIX.get(kind, "")
        if did in draft_by_id:
            report.errors.append(
                ValidationIssue(
                    code="DUPLICATE_DRAFT_ID",
                    path=f"{dpath}.draft_id",
                    message=f"Duplicate draft_id '{did}'.",
                )
            )
        draft_by_id[did] = dn
        if expected_letter and not did.startswith(f"DRAFT-{expected_letter}"):
            report.errors.append(
                ValidationIssue(
                    code="DRAFT_ID_KIND_MISMATCH",
                    path=f"{dpath}.draft_id",
                    message=f"draft_id '{did}' does not match kind '{kind}' (expected prefix DRAFT-{expected_letter}).",
                )
            )

        # Clean-room check on draft node prose (pointer-blind)
        for txt_field in ("display_label", "predicate_label", "what_it_is", "why_it_matters", "goal"):
            txt = dn.get(txt_field)
            if isinstance(txt, str):
                report.errors.extend(
                    _scan_text_clean_room(txt, path=f"{dpath}.{txt_field}", pointer_blind=True)
                )

        if kind == "LEAF":
            skey = str(dn.get("schema_key", ""))
            if skey:
                if skey in existing_schema_keys:
                    report.errors.append(
                        ValidationIssue(
                            code="SCHEMA_KEY_COLLISION",
                            path=f"{dpath}.schema_key",
                            message=f"Draft leaf schema_key '{skey}' collides with an existing {topic} schema property.",
                        )
                    )
                if skey in seen_draft_schema_keys:
                    report.errors.append(
                        ValidationIssue(
                            code="DUPLICATE_DRAFT_SCHEMA_KEY",
                            path=f"{dpath}.schema_key",
                            message=f"Duplicate draft schema_key '{skey}'.",
                        )
                    )
                seen_draft_schema_keys.add(skey)
            pjp = str(dn.get("parent_json_path") or "/facts").rstrip("/")
            leaf_path_map[did] = f"{pjp}/{skey}" if skey else f"/facts/{did.lower()}"
            if isinstance(dn.get("value_schema"), Mapping):
                dvs = dict(dn["value_schema"])
                leaf_value_schemas[did] = dvs
                if dvs.get("required") is True:
                    required_leaf_ids.add(did)

    # Parent existence + topic isolation + acyclicity for draft_nodes
    for idx, dn in enumerate(draft_nodes):
        dpath = f"$.tier_b_changes.draft_nodes[{idx}]"
        pid = str(dn.get("parent_id", ""))
        cross = _check_topic_prefix(pid, expected_prefix, f"{dpath}.parent_id")
        if cross:
            report.errors.append(cross)
        elif pid not in all_active_ids and pid not in draft_by_id:
            report.errors.append(
                ValidationIssue(
                    code="UNKNOWN_PARENT_ID",
                    path=f"{dpath}.parent_id",
                    message=f"parent_id '{pid}' is neither ACTIVE in {topic} nor declared in draft_nodes.",
                )
            )

    # Detect cycles in draft parent pointers
    for did in draft_by_id:
        visited: set[str] = set()
        cur: str | None = did
        while cur in draft_by_id:
            if cur in visited:
                report.errors.append(
                    ValidationIssue(
                        code="CYCLIC_DRAFT_PARENT",
                        path="$.tier_b_changes.draft_nodes",
                        message=f"Cyclic parent_id chain detected involving '{cur}'.",
                    )
                )
                break
            visited.add(cur)
            cur = str(draft_by_id[cur].get("parent_id", ""))

    # Helper sets of valid IDs (active + draft)
    valid_gate_ids = {
        nid for nid, n in active_nodes.items() if n["node_type"] == "GATE"
    } | {did for did, d in draft_by_id.items() if d.get("kind") == "GATE"}
    valid_handoff_ids = {
        nid for nid, n in active_nodes.items() if n["node_type"] == "HANDOFF"
    } | {did for did, d in draft_by_id.items() if d.get("kind") == "HANDOFF"}
    valid_leaf_ids = set(active_leaves.keys()) | {
        did for did, d in draft_by_id.items() if d.get("kind") == "LEAF"
    }

    # 7, 8, 9. AST validation on gate_logic_edits[]
    def _validate_expr(
        expr: Mapping[str, Any],
        path: str,
        *,
        under_not: bool = False,
    ) -> None:
        op = str(expr.get("op", ""))
        if op in {"ALL_OF", "ANY_OF"}:
            for j, sub in enumerate(expr.get("operands", [])):
                _validate_expr(sub, f"{path}.operands[{j}]", under_not=under_not)
            return
        if op == "NOT":
            _validate_expr(expr["operand"], f"{path}.operand", under_not=True)
            return
        if op == "ELSE":
            return

        if op == "LEAF":
            lid = str(expr.get("leaf_id", ""))
            cross = _check_topic_prefix(lid, expected_prefix, f"{path}.leaf_id")
            if cross:
                report.errors.append(cross)
                return
            if lid not in valid_leaf_ids:
                report.errors.append(
                    ValidationIssue(
                        code="UNKNOWN_LEAF_ID",
                        path=f"{path}.leaf_id",
                        message=f"Leaf '{lid}' is not ACTIVE in {topic} or declared in draft_nodes.",
                    )
                )
                return

            vs = leaf_value_schemas.get(lid, {"kind": "STRING", "nullable": True})
            kind = str(vs["kind"])
            comp = str(expr.get("comparator", ""))

            # Check #8: Tri-state UNCLEAR guard (blocking error — strict parity with pytest)
            if under_not and kind == "TRI_STATE" and comp in {"EQ", "IN", "IS_TRUTHY", "IS_FALSY"}:
                report.errors.append(
                    ValidationIssue(
                        code="UNSAFE_NOT_ON_TRI_STATE",
                        path=path,
                        message=(
                            f"NOT wraps TRI_STATE leaf '{lid}' ({comp}). In three-valued logic, "
                            "'UNCLEAR' or missing values satisfy NOT(leaf == 'YES') instead of routing "
                            "to Pass-2 handoff. Express clearance explicitly as EQ 'NO' (or "
                            "ANY_OF([EQ 'NO', IS_NULL]) on optional leaves)."
                        ),
                    )
                )

            # Check #8b: Required vs. Optional IS_NULL guard (strict parity with pytest)
            if comp == "IS_NULL" and lid in required_leaf_ids:
                report.errors.append(
                    ValidationIssue(
                        code="IS_NULL_ON_REQUIRED_LEAF",
                        path=path,
                        message=(
                            f"IS_NULL is forbidden on globally required leaf '{lid}'. "
                            "Required leaves must be explicitly answered (e.g., EQ 'NO') and never "
                            "treat null/missing as equivalent to 'NO'."
                        ),
                    )
                )

            if "compare_leaf_id" in expr:
                cid = str(expr["compare_leaf_id"])
                ccross = _check_topic_prefix(cid, expected_prefix, f"{path}.compare_leaf_id")
                if ccross:
                    report.errors.append(ccross)
                elif cid not in valid_leaf_ids:
                    report.errors.append(
                        ValidationIssue(
                            code="UNKNOWN_LEAF_ID",
                            path=f"{path}.compare_leaf_id",
                            message=f"compare_leaf_id '{cid}' is not ACTIVE in {topic} or declared in draft_nodes.",
                        )
                    )
                return

            if comp in {"GT", "GTE", "LT", "LTE"}:
                if kind not in _NUMERIC_KINDS:
                    report.errors.append(
                        ValidationIssue(
                            code="TYPE_COMPARATOR_MISMATCH",
                            path=path,
                            message=f"Numeric comparator '{comp}' cannot be used on {kind} leaf '{lid}'.",
                        )
                    )
                elif _to_decimal(expr.get("value")) is None:
                    report.errors.append(
                        ValidationIssue(
                            code="TYPE_VALUE_MISMATCH",
                            path=f"{path}.value",
                            message=f"Numeric comparator '{comp}' on leaf '{lid}' requires a numeric value.",
                        )
                    )
            elif comp in {"EQ", "NE"}:
                if "value" not in expr:
                    report.errors.append(
                        ValidationIssue(
                            code="MISSING_COMPARISON_VALUE",
                            path=path,
                            message=f"Comparator '{comp}' on leaf '{lid}' requires 'value' or 'compare_leaf_id'.",
                        )
                    )
                elif not _is_value_compatible(expr["value"], vs):
                    report.errors.append(
                        ValidationIssue(
                            code="TYPE_VALUE_MISMATCH",
                            path=f"{path}.value",
                            message=f"Value {expr['value']!r} is incompatible with {kind} leaf '{lid}'.",
                        )
                    )
            elif comp in {"IN", "NOT_IN"}:
                vals = expr.get("value")
                if not isinstance(vals, list) or not vals:
                    report.errors.append(
                        ValidationIssue(
                            code="TYPE_VALUE_MISMATCH",
                            path=f"{path}.value",
                            message=f"Comparator '{comp}' requires a non-empty list value.",
                        )
                    )
                elif not all(_is_value_compatible(v, vs) for v in vals):
                    report.errors.append(
                        ValidationIssue(
                            code="TYPE_VALUE_MISMATCH",
                            path=f"{path}.value",
                            message=f"One or more elements in {vals!r} are incompatible with {kind} leaf '{lid}'.",
                        )
                    )
            return

        if op == "CALC_VS_POLICY":
            for lkey in ("leaf_id", "ratio_numerator_leaf_id", "ratio_denominator_leaf_id"):
                if lkey in expr:
                    lid = str(expr[lkey])
                    cross = _check_topic_prefix(lid, expected_prefix, f"{path}.{lkey}")
                    if cross:
                        report.errors.append(cross)
                    elif lid not in valid_leaf_ids:
                        report.errors.append(
                            ValidationIssue(
                                code="UNKNOWN_LEAF_ID",
                                path=f"{path}.{lkey}",
                                message=f"Leaf '{lid}' is not ACTIVE in {topic} or declared in draft_nodes.",
                            )
                        )
                    else:
                        lkind = leaf_value_schemas.get(lid, {}).get("kind", "STRING")
                        if lkind not in _NUMERIC_KINDS:
                            report.errors.append(
                                ValidationIssue(
                                    code="TYPE_COMPARATOR_MISMATCH",
                                    path=f"{path}.{lkey}",
                                    message=f"CALC_VS_POLICY requires numeric leaf, but '{lid}' is {lkind}.",
                                )
                            )
            pkey = str(expr.get("policy_key", ""))
            ok, pval = _resolve_dotted(policy, pkey)
            if not ok or _to_decimal(pval) is None:
                report.errors.append(
                    ValidationIssue(
                        code="UNKNOWN_POLICY_KEY",
                        path=f"{path}.policy_key",
                        message=f"Policy key '{pkey}' does not resolve to a numeric threshold in data/company_policy.json.",
                    )
                )
            return

        if op == "SHARED_CONTEXT":
            spath = str(expr.get("path", ""))
            parts = spath.split(".")
            if len(parts) != 3 or parts[0] != "shared_context":
                report.errors.append(
                    ValidationIssue(
                        code="INVALID_SHARED_CONTEXT_PATH",
                        path=f"{path}.path",
                        message=f"Malformed SHARED_CONTEXT path '{spath}'.",
                    )
                )
                return
            sec_props = sc_schema.get("properties", {}).get(parts[1], {}).get("properties", {})
            if parts[2] not in sec_props:
                report.errors.append(
                    ValidationIssue(
                        code="UNKNOWN_SHARED_CONTEXT_PATH",
                        path=f"{path}.path",
                        message=f"SHARED_CONTEXT field '{spath}' does not exist in schemas/shared_context.schema.json.",
                    )
                )
                return
            sc_vs = _extract_leaf_value_schema(sc_schema, f"/{parts[1]}/{parts[2]}")
            comp = str(expr.get("comparator", ""))
            if comp in {"EQ", "NE"} and "value" in expr and not _is_value_compatible(expr["value"], sc_vs):
                report.errors.append(
                    ValidationIssue(
                        code="TYPE_VALUE_MISMATCH",
                        path=f"{path}.value",
                        message=f"Value {expr['value']!r} is incompatible with SHARED_CONTEXT field '{spath}' ({sc_vs['kind']}).",
                    )
                )

    edited_gates_by_id: dict[str, Mapping[str, Any]] = {}
    for idx, gedit in enumerate(gate_logic_edits):
        gpath = f"$.tier_b_changes.gate_logic_edits[{idx}]"
        gid = str(gedit.get("gate_id", ""))
        cross = _check_topic_prefix(gid, expected_prefix, f"{gpath}.gate_id")
        if cross:
            report.errors.append(cross)
        elif gid not in valid_gate_ids:
            report.errors.append(
                ValidationIssue(
                    code="UNKNOWN_GATE_ID",
                    path=f"{gpath}.gate_id",
                    message=f"Gate '{gid}' is not an ACTIVE gate in {topic} or a DRAFT GATE in draft_nodes.",
                )
            )
        edited_gates_by_id[gid] = gedit

        if gedit.get("precondition") is not None:
            _validate_expr(gedit["precondition"], f"{gpath}.precondition")

        eval_mode = str(gedit.get("evaluation_mode", "FIRST_MATCH_PRECEDENCE"))
        seen_outcome_ids: set[str] = set()
        seen_expr_sigs: set[str] = set()
        saw_else = False

        for oidx, out in enumerate(gedit.get("outcomes", [])):
            opath = f"{gpath}.outcomes[{oidx}]"
            oid = str(out.get("outcome_id", ""))
            if oid in seen_outcome_ids:
                report.errors.append(
                    ValidationIssue(
                        code="DUPLICATE_OUTCOME_ID",
                        path=f"{opath}.outcome_id",
                        message=f"Duplicate outcome_id '{oid}' in gate '{gid}'.",
                    )
                )
            seen_outcome_ids.add(oid)

            if eval_mode == "FIRST_MATCH_PRECEDENCE" and saw_else:
                report.errors.append(
                    ValidationIssue(
                        code="UNREACHABLE_OUTCOME_AFTER_ELSE",
                        path=opath,
                        message=f"Outcome '{oid}' appears after an ELSE branch and is unreachable.",
                    )
                )

            when_expr = out.get("when", {})
            sig = _canonical_expr(when_expr)
            if eval_mode == "FIRST_MATCH_PRECEDENCE" and sig in seen_expr_sigs:
                report.errors.append(
                    ValidationIssue(
                        code="SHADOWED_OUTCOME",
                        path=opath,
                        message=f"Outcome '{oid}' repeats an identical condition already matched earlier in gate '{gid}'.",
                    )
                )
            seen_expr_sigs.add(sig)

            if when_expr.get("op") == "ELSE":
                saw_else = True

            ehid = out.get("emitted_handoff_id")
            if ehid is not None:
                hcross = _check_topic_prefix(str(ehid), expected_prefix, f"{opath}.emitted_handoff_id")
                if hcross:
                    report.errors.append(hcross)
                elif str(ehid) not in valid_handoff_ids:
                    report.errors.append(
                        ValidationIssue(
                            code="UNKNOWN_HANDOFF_ID",
                            path=f"{opath}.emitted_handoff_id",
                            message=f"emitted_handoff_id '{ehid}' is not ACTIVE in {topic} or declared in draft_nodes.",
                        )
                    )

            _validate_expr(when_expr, f"{opath}.when")

    # Contagion spec edits integrity
    for idx, cedit in enumerate(contagion_edits):
        cpath = f"$.tier_b_changes.contagion_spec_edits[{idx}]"
        gid = str(cedit.get("gate_id", ""))
        cross = _check_topic_prefix(gid, expected_prefix, f"{cpath}.gate_id")
        if cross:
            report.errors.append(cross)
        elif gid not in valid_gate_ids:
            report.errors.append(
                ValidationIssue(
                    code="UNKNOWN_GATE_ID",
                    path=f"{cpath}.gate_id",
                    message=f"Contagion gate '{gid}' is not ACTIVE in {topic} or declared in draft_nodes.",
                )
            )
        for lfield in ("action_delta_leaf_id", "trailing_numerator_leaf_id", "trailing_denominator_leaf_id"):
            val = cedit.get(lfield)
            if val is not None:
                lcross = _check_topic_prefix(str(val), expected_prefix, f"{cpath}.{lfield}")
                if lcross:
                    report.errors.append(lcross)
                elif str(val) not in valid_leaf_ids:
                    report.errors.append(
                        ValidationIssue(
                            code="UNKNOWN_LEAF_ID",
                            path=f"{cpath}.{lfield}",
                            message=f"Contagion leaf '{val}' is not ACTIVE in {topic} or declared in draft_nodes.",
                        )
                    )
        for j, elid in enumerate(cedit.get("escape_hatch_leaf_ids", [])):
            ecross = _check_topic_prefix(str(elid), expected_prefix, f"{cpath}.escape_hatch_leaf_ids[{j}]")
            if ecross:
                report.errors.append(ecross)
            elif str(elid) not in valid_leaf_ids:
                report.errors.append(
                    ValidationIssue(
                        code="UNKNOWN_LEAF_ID",
                        path=f"{cpath}.escape_hatch_leaf_ids[{j}]",
                        message=f"Escape-hatch leaf '{elid}' is not ACTIVE in {topic} or declared in draft_nodes.",
                    )
                )
        ckp = str(cedit.get("cohort_key_path", ""))
        ck_parts = ckp.split(".")
        if len(ck_parts) != 3 or ck_parts[2] not in sc_schema["properties"].get("cohorts", {}).get("properties", {}):
            report.errors.append(
                ValidationIssue(
                    code="UNKNOWN_COHORT_KEY_PATH",
                    path=f"{cpath}.cohort_key_path",
                    message=f"cohort_key_path '{ckp}' does not exist in schemas/shared_context.schema.json.",
                )
            )
        ptk = cedit.get("policy_threshold_key")
        if ptk is not None:
            ok, _ = _resolve_dotted(policy, str(ptk))
            if not ok:
                report.errors.append(
                    ValidationIssue(
                        code="UNKNOWN_POLICY_KEY",
                        path=f"{cpath}.policy_threshold_key",
                        message=f"policy_threshold_key '{ptk}' does not exist in data/company_policy.json.",
                    )
                )

    # Lifecycle edits integrity
    for idx, ledit in enumerate(lifecycle_edits):
        lpath = f"$.tier_b_changes.lifecycle_edits[{idx}]"
        nid = str(ledit.get("node_id", ""))
        cross = _check_topic_prefix(nid, expected_prefix, f"{lpath}.node_id")
        if cross:
            report.errors.append(cross)
        elif nid not in all_active_ids:
            report.errors.append(
                ValidationIssue(
                    code="UNKNOWN_NODE_ID",
                    path=f"{lpath}.node_id",
                    message=f"Lifecycle target '{nid}' is not ACTIVE in {topic}.",
                )
            )
        for j, sid in enumerate(ledit.get("superseded_by", [])):
            scross = _check_topic_prefix(str(sid), expected_prefix, f"{lpath}.superseded_by[{j}]")
            if scross:
                report.errors.append(scross)
            elif str(sid) not in all_active_ids and str(sid) not in draft_by_id:
                report.errors.append(
                    ValidationIssue(
                        code="UNKNOWN_NODE_ID",
                        path=f"{lpath}.superseded_by[{j}]",
                        message=f"superseded_by '{sid}' is not ACTIVE in {topic} or declared in draft_nodes.",
                    )
                )

    # 10. Mandatory Scenario Test execution
    for idx, sc in enumerate(scenario_tests):
        spath = f"$.tier_b_changes.scenario_tests[{idx}]"
        sid = str(sc.get("scenario_id", f"scenario_{idx}"))
        gid = str(sc.get("gate_id", ""))
        cross = _check_topic_prefix(gid, expected_prefix, f"{spath}.gate_id")
        if cross:
            report.errors.append(cross)
            continue

        # Check all leaf keys in scenario leaf_values for topic isolation
        lvals = sc.get("leaf_values", {})
        for lkey in lvals:
            lcross = _check_topic_prefix(str(lkey), expected_prefix, f"{spath}.leaf_values.{lkey}")
            if lcross:
                report.errors.append(lcross)

        target_gate = edited_gates_by_id.get(gid)
        if target_gate is None:
            # Allow testing an unedited existing gate by adapting its branches into outcome shape
            existing_g = gate_logic_doc.get("gates", {}).get(gid)
            if existing_g is None:
                report.errors.append(
                    ValidationIssue(
                        code="SCENARIO_UNKNOWN_GATE",
                        path=f"{spath}.gate_id",
                        message=f"Scenario '{sid}' references unknown gate '{gid}'.",
                    )
                )
                continue
            target_gate = {
                "gate_id": gid,
                "evaluation_mode": existing_g["evaluation_mode"],
                "precondition": existing_g.get("precondition"),
                "not_applicable_verdict": existing_g.get("not_applicable_verdict", "PRUNED"),
                "outcomes": [
                    {
                        "outcome_id": b["branch_id"],
                        "label": b["label"],
                        "verdict_code": b["verdict"],
                        "when": b["when"],
                    }
                    for b in existing_g["branches"]
                ],
            }

        exp_oid = str(sc["expected_outcome_id"])
        exp_verdict = str(sc["expected_verdict_code"])
        act_oid, act_verdict = evaluate_draft_gate_outcome(
            target_gate,
            leaf_values=lvals,
            policy=policy,
            policy_overrides=sc.get("policy_overrides"),
            shared_context_overrides=sc.get("shared_context_overrides"),
        )
        passed = (act_oid == exp_oid) and (act_verdict == exp_verdict)
        report.scenario_results.append(
            ScenarioTestResult(
                scenario_id=sid,
                gate_id=gid,
                expected_outcome_id=exp_oid,
                actual_outcome_id=act_oid,
                expected_verdict_code=exp_verdict,
                actual_verdict_code=act_verdict,
                passed=passed,
            )
        )
        if not passed:
            report.errors.append(
                ValidationIssue(
                    code="SCENARIO_TEST_FAILED",
                    path=spath,
                    message=(
                        f"Scenario '{sid}' on gate '{gid}' expected ({exp_oid}, {exp_verdict}) "
                        f"but evaluated to ({act_oid}, {act_verdict})."
                    ),
                )
            )

    # 11. Projected LLM FSM byte guard on core schema
    core_doc = copy.deepcopy(schema_docs[core_name])
    base_projected = project_schema_for_llm_fsm(core_doc)
    base_bytes = len(json.dumps(base_projected).encode("utf-8"))

    simulated_core = copy.deepcopy(core_doc)
    injected_count = 0
    for dn in draft_nodes:
        if dn.get("kind") != "LEAF":
            continue
        target_sf = dn.get("target_schema_file")
        if target_sf is None or str(target_sf) == core_name:
            _inject_draft_leaf_into_core(simulated_core, dn)
            injected_count += 1

    sim_projected = project_schema_for_llm_fsm(simulated_core)
    projected_bytes = len(json.dumps(sim_projected).encode("utf-8"))
    delta_bytes = projected_bytes - base_bytes
    within_ceiling = projected_bytes <= LLM_FSM_MAX_BYTES
    report.fsm_projection = {
        "core_schema": core_name,
        "draft_leaves_in_core": injected_count,
        "base_bytes": base_bytes,
        "projected_bytes": projected_bytes,
        "delta_bytes": delta_bytes,
        "max_bytes": LLM_FSM_MAX_BYTES,
        "within_ceiling": within_ceiling,
    }
    if not within_ceiling:
        report.errors.append(
            ValidationIssue(
                code="LLM_FSM_BYTE_CEILING_EXCEEDED",
                path="$.tier_b_changes.draft_nodes",
                message=(
                    f"Simulated projected {core_name} size is {projected_bytes:,} bytes "
                    f"(+{delta_bytes:,} B), exceeding the {LLM_FSM_MAX_BYTES:,}-byte LLM FSM ceiling. "
                    "Route new leaves to a companion primitives schema via 'target_schema_file'."
                ),
            )
        )

    # 12. Dry-run sequential ID minting & Rego v1 candidate preview
    next_seq = dict(node_index.get("next_sequence", {}))
    for dn in draft_nodes:
        did = str(dn.get("draft_id", ""))
        kind = str(dn.get("kind", ""))
        letter = _KIND_TO_PREFIX.get(kind)
        if not letter:
            continue
        seq_num = int(next_seq.get(letter, 1))
        width = 4 if letter == "L" else 3
        report.dry_run_minted_ids[did] = f"{expected_prefix}-{letter}{seq_num:0{width}d}"
        next_seq[letter] = seq_num + 1

    if gate_logic_edits:
        rego_modules = {
            str(n["node_id"]): str(n.get("rego_module", ""))
            for n in node_index["nodes"]
            if n.get("node_type") == "GATE" and n.get("rego_module")
        }
        report.rego_preview = compile_proposal_gate_edits(
            gate_logic_edits,
            leaf_path_map=leaf_path_map,
            topic=topic,
            rego_modules=rego_modules,
            mint_map=report.dry_run_minted_ids,
        )

    # Summarize check statuses
    err_codes = {e.code for e in report.errors}
    warn_codes = {w.code for w in report.warnings}
    report.checks["ip_linter"] = (
        "FAIL"
        if any(c.startswith("IP_LINT_") or "PROVENANCE" in c or "FORBIDDEN" in c for c in err_codes)
        else "PASS"
    )
    report.checks["topic_isolation"] = "FAIL" if "CROSS_TOPIC_REFERENCE" in err_codes else "PASS"
    report.checks["draft_node_integrity"] = (
        "FAIL"
        if any(
            c in err_codes
            for c in {
                "DUPLICATE_DRAFT_ID",
                "DRAFT_ID_KIND_MISMATCH",
                "SCHEMA_KEY_COLLISION",
                "DUPLICATE_DRAFT_SCHEMA_KEY",
                "UNKNOWN_PARENT_ID",
                "CYCLIC_DRAFT_PARENT",
            }
        )
        else "PASS"
    )
    report.checks["type_and_comparator_safety"] = (
        "FAIL"
        if any(
            c in err_codes
            for c in {
                "UNKNOWN_LEAF_ID",
                "UNKNOWN_GATE_ID",
                "UNKNOWN_HANDOFF_ID",
                "UNKNOWN_POLICY_KEY",
                "UNKNOWN_SHARED_CONTEXT_PATH",
                "INVALID_SHARED_CONTEXT_PATH",
                "TYPE_COMPARATOR_MISMATCH",
                "TYPE_VALUE_MISMATCH",
                "MISSING_COMPARISON_VALUE",
                "IS_NULL_ON_REQUIRED_LEAF",
            }
        )
        else "PASS"
    )
    report.checks["tri_state_unclear_guard"] = (
        "FAIL" if "UNSAFE_NOT_ON_TRI_STATE" in err_codes else "PASS"
    )
    report.checks["precedence_and_reachability"] = (
        "FAIL"
        if any(
            c in err_codes
            for c in {"DUPLICATE_OUTCOME_ID", "UNREACHABLE_OUTCOME_AFTER_ELSE", "SHADOWED_OUTCOME"}
        )
        else "PASS"
    )
    report.checks["scenario_tests"] = (
        "FAIL"
        if any(c in err_codes for c in {"SCENARIO_TEST_FAILED", "SCENARIO_UNKNOWN_GATE"})
        else ("PASS" if report.scenario_results else "SKIPPED")
    )
    report.checks["llm_fsm_byte_guard"] = "PASS" if within_ceiling else "FAIL"

    report.valid = len(report.errors) == 0
    return report


def apply_tier_a_proposal(
    bundle: Mapping[str, Any],
    repo_root: Path | str,
    *,
    dry_run: bool = True,
) -> list[str]:
    """Deterministically apply a validated Tier A proposal to descriptions or knowledge cards.

    Returns relative paths of files that were (or would be, when ``dry_run=True``)
    created or modified. Never touches schemas, Rego policies, or runtime ``data/``.
    """
    root = Path(repo_root).resolve()
    if bundle.get("tier") != "TIER_A_TEXT_PATCH":
        raise ValueError("apply_tier_a_proposal only accepts TIER_A_TEXT_PATCH proposals.")

    report = validate_proposal_bundle(bundle, root)
    if not report.valid:
        err_summary = "; ".join(f"{e.code} ({e.path}): {e.message}" for e in report.errors)
        raise ValueError(f"Cannot apply invalid Tier A proposal: {err_summary}")

    topic_cfg = get_topic(str(bundle["topic"]), repo_root=root)
    desc_path = topic_cfg.descriptions_file
    desc_schema = json.loads(
        (root / "schemas" / "node_descriptions.schema.json").read_text(encoding="utf-8")
    )
    kb_schema = json.loads(
        (root / "schemas" / "knowledge_card.schema.json").read_text(encoding="utf-8")
    )
    kb_dir = root / "knowledge" / "general"

    desc_doc = json.loads(desc_path.read_text(encoding="utf-8"))
    desc_dirty = False
    pending_kb_writes: dict[Path, dict[str, Any]] = {}

    for patch in bundle["tier_a_patches"]:
        ptype = patch["patch_type"]
        if ptype == "EDIT_DESCRIPTION_FIELD":
            nid = str(patch["node_id"])
            fld = str(patch["field"])
            entry = desc_doc["nodes"][nid]
            entry[fld] = patch["new_value"]
            if entry.get("provenance") != "ORIGINAL_CPA_AUTHORED":
                entry["provenance"] = "CPA_REVIEWED"
            desc_dirty = True

        elif ptype == "EDIT_KNOWLEDGE_CARD_FIELD":
            kb_id = str(patch["kb_id"])
            kb_path = kb_dir / f"{kb_id}.json"
            card = pending_kb_writes.get(kb_path) or json.loads(
                kb_path.read_text(encoding="utf-8")
            )
            card[str(patch["field"])] = copy.deepcopy(patch["new_value"])
            pending_kb_writes[kb_path] = card

        elif ptype == "ADD_KNOWLEDGE_CARD":
            nid = str(patch["node_id"])
            card_in = patch["card"]
            kb_id = str(card_in.get("kb_id") or _build_next_kb_id(nid, kb_dir))
            kb_path = kb_dir / f"{kb_id}.json"
            card: dict[str, Any] = {
                "kb_id": kb_id,
                "node_id": nid,
                "industry_scope": list(card_in["industry_scope"]),
                "entry_type": str(card_in["entry_type"]),
                "title": str(card_in["title"]),
                "human_discovery_playbook": list(card_in["human_discovery_playbook"]),
                "agent_prompt_hint": str(card_in["agent_prompt_hint"]),
                "common_traps": list(card_in["common_traps"]),
                "ip_provenance": str(card_in["ip_provenance"]),
                "status": "ACTIVE",
            }
            if "sec_staff_pointers" in card_in:
                card["sec_staff_pointers"] = copy.deepcopy(card_in["sec_staff_pointers"])
            pending_kb_writes[kb_path] = card

    touched: list[str] = []
    if desc_dirty:
        Draft202012Validator(desc_schema).validate(desc_doc)
        violations = lint_document(desc_doc, source=str(desc_path))
        if violations:
            raise ValueError(f"IP lint failed on updated descriptions: {violations}")
        rel = desc_path.relative_to(root).as_posix()
        touched.append(rel)
        if not dry_run:
            desc_path.write_text(
                json.dumps(desc_doc, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )

    for kb_path, card in sorted(pending_kb_writes.items()):
        Draft202012Validator(kb_schema).validate(card)
        violations = lint_document(card, source=str(kb_path))
        if violations:
            raise ValueError(f"IP lint failed on knowledge card '{kb_path.name}': {violations}")
        rel = kb_path.relative_to(root).as_posix()
        touched.append(rel)
        if not dry_run:
            kb_path.parent.mkdir(parents=True, exist_ok=True)
            kb_path.write_text(
                json.dumps(card, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )

    return touched
