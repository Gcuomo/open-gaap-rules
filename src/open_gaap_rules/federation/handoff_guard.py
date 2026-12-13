"""Typed inter-topic handoff envelope validator with cycle detection and depth ceiling."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping

from jsonschema import Draft202012Validator, ValidationError

from open_gaap_rules.paths import get_engine_paths

HARD_MAX_CALL_DEPTH: int = 3


@dataclass(frozen=True)
class HandoffValidationResult:
    """Structured result of ``validate_handoff_envelope``."""

    valid: bool
    error_code: str | None = None
    errors: list[str] = field(default_factory=list)


def validate_handoff_envelope(envelope: Mapping[str, Any]) -> HandoffValidationResult:
    """Validate an inter-topic handoff envelope against schema, depth ceiling, and cycle guard."""
    paths = get_engine_paths()
    schema = json.loads(paths.handoff_envelope_schema.read_text(encoding="utf-8"))

    # 1. Explicit depth ceiling check first so callers receive crisp MAX_DEPTH_EXCEEDED_ERROR
    max_depth = envelope.get("max_call_depth", HARD_MAX_CALL_DEPTH)
    call_depth = envelope.get("call_depth", 0)
    if (
        isinstance(max_depth, int)
        and isinstance(call_depth, int)
        and (
            max_depth > HARD_MAX_CALL_DEPTH
            or call_depth > max_depth
            or call_depth > HARD_MAX_CALL_DEPTH
        )
    ):
        return HandoffValidationResult(
            valid=False,
            error_code="MAX_DEPTH_EXCEEDED_ERROR",
            errors=[
                f"Handoff call_depth={call_depth} exceeds allowed max_call_depth={min(max_depth, HARD_MAX_CALL_DEPTH)} (hard ceiling={HARD_MAX_CALL_DEPTH})."
            ],
        )

    # 2. JSON Schema Draft 2020-12 conformance
    try:
        Draft202012Validator(schema).validate(dict(envelope))
    except ValidationError as exc:
        return HandoffValidationResult(
            valid=False,
            error_code="SCHEMA_VALIDATION_ERROR",
            errors=[exc.message],
        )

    # 3. Call-stack length consistency with depth ceiling
    call_stack = envelope.get("call_stack", [])
    if len(call_stack) > min(int(envelope["max_call_depth"]), HARD_MAX_CALL_DEPTH):
        return HandoffValidationResult(
            valid=False,
            error_code="MAX_DEPTH_EXCEEDED_ERROR",
            errors=[
                f"call_stack length {len(call_stack)} exceeds max_call_depth={envelope['max_call_depth']}."
            ],
        )

    # 4. Cycle detection: reject re-entry of identical (callee_topic, callee_port, unit_of_account_id)
    target_tuple = (
        str(envelope["callee_topic"]),
        str(envelope["callee_port"]),
        str(envelope["unit_of_account_id"]),
    )
    seen_frames: set[tuple[str, str, str]] = set()
    for frame in call_stack:
        ft = (
            str(frame["topic"]),
            str(frame["port"]),
            str(frame["unit_of_account_id"]),
        )
        if ft == target_tuple or ft in seen_frames:
            return HandoffValidationResult(
                valid=False,
                error_code="CYCLE_DETECTED_ERROR",
                errors=[
                    f"Cyclic inter-topic handoff detected for (topic={target_tuple[0]}, port={target_tuple[1]}, unit_of_account={target_tuple[2]})."
                ],
            )
        seen_frames.add(ft)

    return HandoffValidationResult(valid=True, error_code=None, errors=[])
