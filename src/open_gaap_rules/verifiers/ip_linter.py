"""IP Provenance & Clean-Room Linter for normative knowledge artifacts.

Enforces the non-negotiable IP clean-room rules defined in ARCHITECTURE.md:
- Every normative knowledge record must declare a valid ``ip_provenance`` enum.
- Any ``METADATA_POINTER_ONLY`` record must never contain non-empty text prose
  fields (``verbatim_text``, ``excerpt``, ``distilled_summary``, ``full_text``,
  ``paraphrase``, ``summary_text``).
- Any ``COMMERCIAL_LICENSE_BOUND`` repository artifact must store only adapter
  pointers (``text_ref``), never inline copyrighted text fields.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

VALID_IP_PROVENANCE: frozenset[str] = frozenset(
    {
        "PUBLIC_DOMAIN_US_GOV",
        "ORIGINAL_CPA_AUTHORED",
        "AI_DRAFT_SEED",
        "METADATA_POINTER_ONLY",
        "COMMERCIAL_LICENSE_BOUND",
    }
)

FORBIDDEN_METADATA_TEXT_FIELDS: frozenset[str] = frozenset(
    {
        "verbatim_text",
        "excerpt",
        "distilled_summary",
        "full_text",
        "paraphrase",
        "summary_text",
    }
)

RECORD_COLLECTION_KEYS: frozenset[str] = frozenset({"records", "entries"})


@dataclass(frozen=True)
class IPLintViolation:
    """Single IP provenance or clean-room rule violation."""

    source: str
    path: str
    code: str
    message: str


def _is_non_empty_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return len(value.strip()) > 0
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) > 0
    return True


def _scan_forbidden_fields(
    obj: Any,
    *,
    source: str,
    path: str,
    provenance: str,
    violation_code: str,
) -> list[IPLintViolation]:
    violations: list[IPLintViolation] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in RECORD_COLLECTION_KEYS and isinstance(value, list):
                continue
            child_path = f"{path}.{key}"
            if key in FORBIDDEN_METADATA_TEXT_FIELDS and _is_non_empty_value(value):
                violations.append(
                    IPLintViolation(
                        source=source,
                        path=child_path,
                        code=violation_code,
                        message=(
                            f"Field '{key}' must be omitted or empty when "
                            f"ip_provenance is '{provenance}'."
                        ),
                    )
                )
            elif isinstance(value, (dict, list)):
                violations.extend(
                    _scan_forbidden_fields(
                        value,
                        source=source,
                        path=child_path,
                        provenance=provenance,
                        violation_code=violation_code,
                    )
                )
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                violations.extend(
                    _scan_forbidden_fields(
                        item,
                        source=source,
                        path=f"{path}[{idx}]",
                        provenance=provenance,
                        violation_code=violation_code,
                    )
                )
    return violations


def lint_record(
    record: Any,
    source: str = "<memory>",
    path: str = "$",
) -> list[IPLintViolation]:
    """Validate a single normative record against IP provenance rules."""
    violations: list[IPLintViolation] = []

    if not isinstance(record, dict):
        violations.append(
            IPLintViolation(
                source=source,
                path=path,
                code="INVALID_RECORD_TYPE",
                message=f"Expected normative record object, got {type(record).__name__}.",
            )
        )
        return violations

    if "ip_provenance" not in record:
        violations.append(
            IPLintViolation(
                source=source,
                path=f"{path}.ip_provenance",
                code="MISSING_IP_PROVENANCE",
                message="Normative record is missing required 'ip_provenance' field.",
            )
        )
        return violations

    provenance = record["ip_provenance"]
    if not isinstance(provenance, str) or provenance not in VALID_IP_PROVENANCE:
        violations.append(
            IPLintViolation(
                source=source,
                path=f"{path}.ip_provenance",
                code="INVALID_IP_PROVENANCE",
                message=(
                    f"Invalid ip_provenance '{provenance}'. Must be one of: "
                    f"{sorted(VALID_IP_PROVENANCE)}."
                ),
            )
        )
        return violations

    if provenance == "METADATA_POINTER_ONLY":
        violations.extend(
            _scan_forbidden_fields(
                record,
                source=source,
                path=path,
                provenance=provenance,
                violation_code="METADATA_POINTER_PROSE_FORBIDDEN",
            )
        )
    elif provenance == "COMMERCIAL_LICENSE_BOUND":
        violations.extend(
            _scan_forbidden_fields(
                record,
                source=source,
                path=path,
                provenance=provenance,
                violation_code="COMMERCIAL_LICENSE_INLINE_TEXT_FORBIDDEN",
            )
        )

    return violations


def _lint_container(
    container: dict[str, Any],
    source: str,
    path: str,
) -> list[IPLintViolation]:
    violations = lint_record(container, source=source, path=path)
    for col_key in sorted(RECORD_COLLECTION_KEYS):
        if col_key in container:
            items = container[col_key]
            if not isinstance(items, list):
                violations.append(
                    IPLintViolation(
                        source=source,
                        path=f"{path}.{col_key}",
                        code="INVALID_COLLECTION_TYPE",
                        message=f"Expected list for '{col_key}', got {type(items).__name__}.",
                    )
                )
            else:
                for idx, item in enumerate(items):
                    violations.extend(
                        lint_record(item, source=source, path=f"{path}.{col_key}[{idx}]")
                    )
    return violations


def lint_document(document: Any, source: str = "<memory>") -> list[IPLintViolation]:
    """Validate a parsed JSON normative document (object, namespaced wrapper, or list)."""
    if isinstance(document, list):
        violations: list[IPLintViolation] = []
        for idx, item in enumerate(document):
            violations.extend(lint_record(item, source=source, path=f"$[{idx}]"))
        return violations

    if not isinstance(document, dict):
        return [
            IPLintViolation(
                source=source,
                path="$",
                code="INVALID_DOCUMENT_TYPE",
                message=f"Expected JSON object or array, got {type(document).__name__}.",
            )
        ]

    # Direct normative record or registry object at root
    if "ip_provenance" in document or any(k in document for k in RECORD_COLLECTION_KEYS):
        return _lint_container(document, source=source, path="$")

    # OPA data namespace wrapper(s) (single-file {"company_policy": {...}} or combined bundle data.json)
    if len(document) == 0 and Path(source).name == "data.json":
        return []
    if len(document) >= 1 and all(
        isinstance(inner, dict)
        and ("ip_provenance" in inner or any(k in inner for k in RECORD_COLLECTION_KEYS))
        for inner in document.values()
    ):
        violations = []
        for wrapper_key, inner in sorted(document.items()):
            violations.extend(
                _lint_container(inner, source=source, path=f"$.{wrapper_key}")
            )
        return violations
    if len(document) == 1:
        (wrapper_key, inner), = document.items()
        if isinstance(inner, dict):
            return _lint_container(inner, source=source, path=f"$.{wrapper_key}")
        if isinstance(inner, list):
            violations = []
            for idx, item in enumerate(inner):
                violations.extend(
                    lint_record(item, source=source, path=f"$.{wrapper_key}[{idx}]")
                )
            return violations

    return lint_record(document, source=source, path="$")


def lint_file(file_path: Path | str) -> list[IPLintViolation]:
    """Load and lint a single JSON file."""
    path = Path(file_path)
    try:
        raw_text = path.read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        return [
            IPLintViolation(
                source=str(path),
                path="$",
                code="JSON_LOAD_ERROR",
                message=str(exc),
            )
        ]
    return lint_document(parsed, source=str(path))


def lint_paths(paths: Iterable[Path | str]) -> list[IPLintViolation]:
    """Lint one or more JSON files or directories recursively."""
    violations: list[IPLintViolation] = []
    for raw in paths:
        target = Path(raw)
        if not target.exists():
            violations.append(
                IPLintViolation(
                    source=str(target),
                    path="$",
                    code="PATH_NOT_FOUND",
                    message=f"Target path does not exist: {target}",
                )
            )
            continue
        if target.is_dir():
            for json_file in sorted(target.rglob("*.json")):
                violations.extend(lint_file(json_file))
        else:
            violations.extend(lint_file(target))
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce IP provenance & clean-room rules on normative JSON artifacts."
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="JSON files or directories to lint.",
    )
    args = parser.parse_args(argv)
    violations = lint_paths(args.paths)
    if violations:
        for v in violations:
            print(f"[FAIL] {v.source} ({v.path}) [{v.code}]: {v.message}", file=sys.stderr)
        print(f"\nIP lint failed with {len(violations)} violation(s).", file=sys.stderr)
        return 1
    print(f"IP lint passed with 0 violations across: {', '.join(args.paths)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
