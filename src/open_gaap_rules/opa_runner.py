"""Windows Python <-> WSL OPA subprocess bridge for Rego v1 evaluation.

Defaults to ``["wsl", "opa"]`` on Windows and ``["opa"]`` on POSIX, overridable
via the ``OPA_CMD`` environment variable. Always sets ``cwd=str(self.repo_root)``
(defaulting to ``open_gaap_rules.paths.get_engine_root()``), passes input strictly
over stdin (``--stdin-input``), passes policy/data directories strictly as POSIX
relative paths (``data/``, ``rego/``), and applies optional ``company_policy_override``
purely in-memory via Rego's ``with`` clause—zero temporary files on disk, even when
invoked from an external repository such as ``gaap-eval-harness``.
"""

from __future__ import annotations

import copy
import json
import os
import shlex
import subprocess
from pathlib import Path
from typing import Any, Mapping, Sequence

from open_gaap_rules.paths import get_engine_root

PIPELINE_DECISION_QUERY = "data.usgaap.asc606.pipeline.decision"
PIPELINE_PROOF_BUNDLE_QUERY = (
    '{"decision": data.usgaap.asc606.pipeline.decision, '
    '"proof_trace": data.usgaap.asc606.pipeline.proof_trace}'
)
ASC842_PIPELINE_DECISION_QUERY = "data.usgaap.asc842.pipeline.decision"
ASC842_PIPELINE_PROOF_BUNDLE_QUERY = (
    '{"decision": data.usgaap.asc842.pipeline.decision, '
    '"proof_trace": data.usgaap.asc842.pipeline.proof_trace}'
)
ASC718_MAIN_DECISION_QUERY = "data.usgaap.asc718.main.decision"
ASC718_MAIN_PROOF_BUNDLE_QUERY = (
    '{"decision": data.usgaap.asc718.main.decision, '
    '"proof_trace": data.usgaap.asc718.main.proof_trace}'
)
ASC805_MAIN_DECISION_QUERY = "data.usgaap.asc805.main.decision"
ASC805_MAIN_PROOF_BUNDLE_QUERY = (
    '{"decision": data.usgaap.asc805.main.decision, '
    '"proof_trace": data.usgaap.asc805.main.proof_trace}'
)
ASC350_MAIN_DECISION_QUERY = "data.usgaap.asc350.main.decision"
ASC350_MAIN_PROOF_BUNDLE_QUERY = (
    '{"decision": data.usgaap.asc350.main.decision, '
    '"proof_trace": data.usgaap.asc350.main.proof_trace}'
)
MODIFICATIONS_DECISION_QUERY = "data.usgaap.asc606.overlays.contract_modifications.decision"
META_PRECEDENCE_QUERY = "data.usgaap.meta.precedence.decision"


class OPAExecutionError(RuntimeError):
    """Raised when OPA exits non-zero or emits invalid/empty JSON."""

    def __init__(
        self,
        message: str,
        *,
        command: Sequence[str],
        returncode: int | None = None,
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.command = list(command)
        self.returncode = returncode
        self.stderr = stderr


def _deep_merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if (
            key in merged
            and isinstance(merged[key], dict)
            and isinstance(value, Mapping)
        ):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def resolve_opa_command(opa_cmd: Sequence[str] | None = None) -> list[str]:
    """Resolve the OPA CLI prefix from explicit argument, OPA_CMD env var, or OS default."""
    if opa_cmd is not None:
        return list(opa_cmd)
    env_cmd = os.environ.get("OPA_CMD", "").strip()
    if env_cmd:
        return shlex.split(env_cmd)
    if os.name == "nt":
        return ["wsl", "opa"]
    return ["opa"]


class OPARunner:
    """Lightweight typed wrapper around ``opa eval`` using zero temp files."""

    def __init__(
        self,
        *,
        repo_root: Path | str | None = None,
        opa_cmd: Sequence[str] | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        resolved_root = get_engine_root() if repo_root is None else Path(repo_root)
        self.repo_root = resolved_root.resolve()
        self.opa_cmd = resolve_opa_command(opa_cmd)
        self.timeout_seconds = timeout_seconds

    def _compose_query(
        self,
        query: str,
        company_policy_override: Mapping[str, Any] | None,
    ) -> str:
        if company_policy_override is None:
            return query
        base_policy_path = self.repo_root / "data" / "company_policy.json"
        base_policy = json.loads(base_policy_path.read_text(encoding="utf-8"))[
            "company_policy"
        ]
        override_body = (
            company_policy_override["company_policy"]
            if "company_policy" in company_policy_override
            and isinstance(company_policy_override["company_policy"], Mapping)
            else company_policy_override
        )
        merged_policy = _deep_merge(base_policy, override_body)
        policy_literal = json.dumps(merged_policy, separators=(",", ":"))
        return f"{query} with data.company_policy as {policy_literal}"

    def _run_opa_eval(
        self,
        query: str,
        input_payload: Mapping[str, Any],
        *,
        extra_args: Sequence[str] = (),
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        effective_query = self._compose_query(query, company_policy_override)
        cmd = [
            *self.opa_cmd,
            "eval",
            "--stdin-input",
            "-d",
            "data/",
            "-d",
            "rego/",
            *extra_args,
            effective_query,
        ]
        stdin_json = json.dumps(input_payload)
        proc = subprocess.run(
            cmd,
            input=stdin_json,
            text=True,
            capture_output=True,
            cwd=str(self.repo_root),
            timeout=self.timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            raise OPAExecutionError(
                f"OPA eval failed (exit {proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}",
                command=cmd,
                returncode=proc.returncode,
                stderr=proc.stderr,
            )
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise OPAExecutionError(
                f"OPA eval returned malformed JSON: {exc}",
                command=cmd,
                returncode=proc.returncode,
                stderr=proc.stderr,
            ) from exc
        if not isinstance(parsed, dict):
            raise OPAExecutionError(
                f"Unexpected OPA JSON root type: {type(parsed).__name__}",
                command=cmd,
                returncode=proc.returncode,
                stderr=proc.stderr,
            )
        return parsed

    def eval_query(
        self,
        query: str,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> Any:
        """Evaluate a Rego query and return the first expression value."""
        raw = self._run_opa_eval(
            query,
            input_payload,
            company_policy_override=company_policy_override,
        )
        results = raw.get("result")
        if not results or not isinstance(results, list):
            raise OPAExecutionError(
                f"OPA query '{query}' produced undefined/empty result.",
                command=self.opa_cmd,
            )
        expressions = results[0].get("expressions")
        if not expressions or not isinstance(expressions, list):
            raise OPAExecutionError(
                f"OPA query '{query}' produced no expressions.",
                command=self.opa_cmd,
            )
        return expressions[0].get("value")

    def eval_pipeline(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``data.usgaap.asc606.pipeline.decision``."""
        value = self.eval_query(
            PIPELINE_DECISION_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict):
            raise OPAExecutionError(
                f"Expected dict from {PIPELINE_DECISION_QUERY}, got {type(value).__name__}.",
                command=self.opa_cmd,
            )
        return value

    def eval_pipeline_with_proof_trace(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``pipeline.decision`` and ``pipeline.proof_trace`` in one OPA call."""
        value = self.eval_query(
            PIPELINE_PROOF_BUNDLE_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict) or "decision" not in value or "proof_trace" not in value:
            raise OPAExecutionError(
                "Expected {'decision', 'proof_trace'} dict from pipeline proof bundle query.",
                command=self.opa_cmd,
            )
        return value

    def eval_asc842_pipeline(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``data.usgaap.asc842.pipeline.decision``."""
        value = self.eval_query(
            ASC842_PIPELINE_DECISION_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict):
            raise OPAExecutionError(
                f"Expected dict from {ASC842_PIPELINE_DECISION_QUERY}, got {type(value).__name__}.",
                command=self.opa_cmd,
            )
        return value

    def eval_asc842_pipeline_with_proof_trace(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``usgaap.asc842.pipeline.decision`` and ``proof_trace`` in one OPA call."""
        value = self.eval_query(
            ASC842_PIPELINE_PROOF_BUNDLE_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict) or "decision" not in value or "proof_trace" not in value:
            raise OPAExecutionError(
                "Expected {'decision', 'proof_trace'} dict from ASC 842 pipeline proof bundle query.",
                command=self.opa_cmd,
            )
        return value

    def eval_asc718_main(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``data.usgaap.asc718.main.decision``."""
        value = self.eval_query(
            ASC718_MAIN_DECISION_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict):
            raise OPAExecutionError(
                f"Expected dict from {ASC718_MAIN_DECISION_QUERY}, got {type(value).__name__}.",
                command=self.opa_cmd,
            )
        return value

    def eval_asc718_main_with_proof_trace(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``usgaap.asc718.main.decision`` and ``proof_trace`` in one OPA call."""
        value = self.eval_query(
            ASC718_MAIN_PROOF_BUNDLE_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict) or "decision" not in value or "proof_trace" not in value:
            raise OPAExecutionError(
                "Expected {'decision', 'proof_trace'} dict from ASC 718 main proof bundle query.",
                command=self.opa_cmd,
            )
        return value

    def eval_asc805_main(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``data.usgaap.asc805.main.decision``."""
        value = self.eval_query(
            ASC805_MAIN_DECISION_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict):
            raise OPAExecutionError(
                f"Expected dict from {ASC805_MAIN_DECISION_QUERY}, got {type(value).__name__}.",
                command=self.opa_cmd,
            )
        return value

    def eval_asc805_main_with_proof_trace(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``usgaap.asc805.main.decision`` and ``proof_trace`` in one OPA call."""
        value = self.eval_query(
            ASC805_MAIN_PROOF_BUNDLE_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict) or "decision" not in value or "proof_trace" not in value:
            raise OPAExecutionError(
                "Expected {'decision', 'proof_trace'} dict from ASC 805 main proof bundle query.",
                command=self.opa_cmd,
            )
        return value

    def eval_asc350_main(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``data.usgaap.asc350.main.decision``."""
        value = self.eval_query(
            ASC350_MAIN_DECISION_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict):
            raise OPAExecutionError(
                f"Expected dict from {ASC350_MAIN_DECISION_QUERY}, got {type(value).__name__}.",
                command=self.opa_cmd,
            )
        return value

    def eval_asc350_main_with_proof_trace(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``usgaap.asc350.main.decision`` and ``proof_trace`` in one OPA call."""
        value = self.eval_query(
            ASC350_MAIN_PROOF_BUNDLE_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict) or "decision" not in value or "proof_trace" not in value:
            raise OPAExecutionError(
                "Expected {'decision', 'proof_trace'} dict from ASC 350 main proof bundle query.",
                command=self.opa_cmd,
            )
        return value

    def eval_meta_precedence(
        self,
        input_payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Evaluate ``data.usgaap.meta.precedence.decision``."""
        value = self.eval_query(META_PRECEDENCE_QUERY, input_payload)
        if not isinstance(value, dict):
            raise OPAExecutionError(
                f"Expected dict from {META_PRECEDENCE_QUERY}, got {type(value).__name__}.",
                command=self.opa_cmd,
            )
        return value

    def eval_contract_modifications(
        self,
        input_payload: Mapping[str, Any],
        *,
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate ``data.usgaap.asc606.overlays.contract_modifications.decision``."""
        value = self.eval_query(
            MODIFICATIONS_DECISION_QUERY,
            input_payload,
            company_policy_override=company_policy_override,
        )
        if not isinstance(value, dict):
            raise OPAExecutionError(
                f"Expected dict from {MODIFICATIONS_DECISION_QUERY}, got {type(value).__name__}.",
                command=self.opa_cmd,
            )
        return value

    def partial_eval(
        self,
        query: str,
        input_payload: Mapping[str, Any],
        *,
        unknowns: Sequence[str] = ("input.resolved_judgments",),
        company_policy_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run OPA partial evaluation with specified unknowns (e.g. ``input.resolved_judgments``)."""
        extra: list[str] = ["--partial"]
        for unk in unknowns:
            extra.extend(["--unknowns", unk])
        return self._run_opa_eval(
            query,
            input_payload,
            extra_args=extra,
            company_policy_override=company_policy_override,
        )
