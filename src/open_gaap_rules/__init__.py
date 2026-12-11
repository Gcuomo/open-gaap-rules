"""open-gaap-rules: IP-clean U.S. GAAP (ASC 606 & ASC 340-40) neuro-symbolic rules engine."""

from __future__ import annotations

from open_gaap_rules.opa_runner import (
    MODIFICATIONS_DECISION_QUERY,
    PIPELINE_DECISION_QUERY,
    OPAExecutionError,
    OPARunner,
    resolve_opa_command,
)
from open_gaap_rules.paths import (
    EnginePaths,
    get_data_dir,
    get_engine_git_sha,
    get_engine_paths,
    get_engine_root,
    get_engine_version,
    get_knowledge_dir,
    get_metadata_dir,
    get_rego_dir,
    get_schemas_dir,
)

__version__ = get_engine_version()

__all__ = [
    "EnginePaths",
    "MODIFICATIONS_DECISION_QUERY",
    "OPAExecutionError",
    "OPARunner",
    "PIPELINE_DECISION_QUERY",
    "__version__",
    "get_data_dir",
    "get_engine_git_sha",
    "get_engine_paths",
    "get_engine_root",
    "get_engine_version",
    "get_knowledge_dir",
    "get_metadata_dir",
    "get_rego_dir",
    "get_schemas_dir",
    "resolve_opa_command",
]
