"""Package-safe asset path resolution for open-gaap-rules.

Resolves ``schemas/``, ``rego/``, and ``data/`` reliably across editable checkouts,
downstream repositories (e.g., ``gaap-eval-harness``), and installed packages using
``importlib.resources`` fallback.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from importlib import metadata, resources
from pathlib import Path

from open_gaap_rules.topics import (
    TopicConfig,
    active_topic_ids,
    get_topic,
    load_topics,
)

PACKAGE_VERSION_FALLBACK = "0.1.0"


@dataclass(frozen=True)
class EnginePaths:
    """Resolved filesystem paths for open-gaap-rules static assets."""

    engine_root: Path
    schemas_dir: Path
    rego_dir: Path
    data_dir: Path
    metadata_dir: Path
    knowledge_dir: Path
    governance_dir: Path
    contract_core_schema: Path
    mod_primitives_schema: Path
    asc842_lease_core_schema: Path
    asc842_mod_primitives_schema: Path
    irac_schema: Path
    node_index_schema: Path
    gate_logic_schema: Path
    node_descriptions_schema: Path
    proposal_bundle_schema: Path
    topics_schema: Path
    contributors_schema: Path
    knowledge_card_schema: Path
    proof_certificate_schema: Path
    shared_context_schema: Path
    handoff_envelope_schema: Path
    balance_metadata_schema: Path
    active_registry: Path
    company_policy: Path
    topics_registry_path: Path
    contributors_registry_path: Path
    node_index_path: Path
    asc842_node_index_path: Path
    asc606_gate_logic_path: Path
    asc842_gate_logic_path: Path
    asc606_descriptions_path: Path
    asc842_descriptions_path: Path


def get_engine_root() -> Path:
    """Return the resolved root directory containing ``schemas/``, ``rego/``, and ``data/``."""
    # 1. Editable / source checkout layout: <repo>/src/open_gaap_rules/paths.py
    checkout_root = Path(__file__).resolve().parents[2]
    if (
        (checkout_root / "schemas").is_dir()
        and (checkout_root / "rego").is_dir()
        and (checkout_root / "data").is_dir()
    ):
        return checkout_root

    # 2. Installed package resource fallback
    pkg_dir = Path(str(resources.files("open_gaap_rules")))
    for candidate in (pkg_dir, pkg_dir.parent, pkg_dir.parent.parent):
        if (
            (candidate / "schemas").is_dir()
            and (candidate / "rego").is_dir()
            and (candidate / "data").is_dir()
        ):
            return candidate.resolve()

    raise FileNotFoundError(
        "Unable to locate open-gaap-rules asset root containing schemas/, rego/, and data/."
    )


def get_schemas_dir() -> Path:
    """Return the path to the engine ``schemas/`` directory."""
    return get_engine_root() / "schemas"


def get_rego_dir() -> Path:
    """Return the path to the engine ``rego/`` directory."""
    return get_engine_root() / "rego"


def get_data_dir() -> Path:
    """Return the path to the engine ``data/`` directory."""
    return get_engine_root() / "data"


def get_metadata_dir() -> Path:
    """Return the path to the non-OPA ``metadata/`` directory (node index registries)."""
    return get_engine_root() / "metadata"


def get_knowledge_dir() -> Path:
    """Return the path to the clean-room ``knowledge/`` directory (advisory knowledge cards)."""
    return get_engine_root() / "knowledge"


def get_engine_paths() -> EnginePaths:
    """Return all canonical engine directories and file paths in one structured object."""
    root = get_engine_root()
    schemas = root / "schemas"
    rego = root / "rego"
    data = root / "data"
    metadata_dir = root / "metadata"
    knowledge_dir = root / "knowledge"
    governance_dir = root / "governance"
    asc606_cfg = get_topic("asc606", repo_root=root)
    asc842_cfg = get_topic("asc842", repo_root=root)
    return EnginePaths(
        engine_root=root,
        schemas_dir=schemas,
        rego_dir=rego,
        data_dir=data,
        metadata_dir=metadata_dir,
        knowledge_dir=knowledge_dir,
        governance_dir=governance_dir,
        contract_core_schema=asc606_cfg.core_schema_file,
        mod_primitives_schema=asc606_cfg.schema_files[1],
        asc842_lease_core_schema=asc842_cfg.core_schema_file,
        asc842_mod_primitives_schema=asc842_cfg.schema_files[1],
        irac_schema=schemas / "irac_plus_v2.schema.json",
        node_index_schema=schemas / "node_index.schema.json",
        gate_logic_schema=schemas / "gate_logic.schema.json",
        node_descriptions_schema=schemas / "node_descriptions.schema.json",
        proposal_bundle_schema=schemas / "proposal_bundle.schema.json",
        topics_schema=schemas / "topics.schema.json",
        contributors_schema=schemas / "contributors.schema.json",
        knowledge_card_schema=schemas / "knowledge_card.schema.json",
        proof_certificate_schema=schemas / "proof_certificate.schema.json",
        shared_context_schema=schemas / "shared_context.schema.json",
        handoff_envelope_schema=schemas / "handoff_envelope.schema.json",
        balance_metadata_schema=schemas / "balance_metadata.schema.json",
        active_registry=data / "asc_active_registry.json",
        company_policy=data / "company_policy.json",
        topics_registry_path=governance_dir / "topics.json",
        contributors_registry_path=governance_dir / "contributors.json",
        node_index_path=asc606_cfg.node_index_file,
        asc842_node_index_path=asc842_cfg.node_index_file,
        asc606_gate_logic_path=asc606_cfg.gate_logic_file,
        asc842_gate_logic_path=asc842_cfg.gate_logic_file,
        asc606_descriptions_path=asc606_cfg.descriptions_file,
        asc842_descriptions_path=asc842_cfg.descriptions_file,
    )


def get_engine_version() -> str:
    """Return installed distribution version for ``open-gaap-rules``."""
    try:
        return metadata.version("open-gaap-rules")
    except metadata.PackageNotFoundError:
        return PACKAGE_VERSION_FALLBACK


def get_engine_git_sha() -> str:
    """Return the Git HEAD commit SHA of the open-gaap-rules checkout, if available."""
    try:
        root = get_engine_root()
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, FileNotFoundError):
        pass
    return "UNTRACKED_NO_GIT"
