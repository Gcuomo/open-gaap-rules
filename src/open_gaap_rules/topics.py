"""Data-driven topic registry loader backed by ``governance/topics.json``.

Eliminates hardcoded ``asc606`` / ``asc842`` path branches across manifest export,
WASM bundle builds, pointer-blind description checks, governance allowlists, and tests.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator


@dataclass(frozen=True)
class TopicConfig:
    """Validated topic configuration entry resolved against a repository root."""

    repo_root: Path
    id: str
    namespace: str
    code: str
    title: str
    short_title: str
    category: str
    maturity: str
    status: str
    order: int
    root_node_id: str
    policy_dir: str
    node_index_path: str
    gate_logic_path: str
    descriptions_path: str
    bundle_dir: str
    conformance_dir: str
    core_schema_path: str
    schema_paths: tuple[str, ...]
    policy_roots: tuple[str, ...]
    bundle_scope: str
    opa_source_paths: tuple[str, ...]
    opa_entrypoints: tuple[str, ...]
    opa_extra_entrypoints: tuple[str, ...] = ()

    @property
    def policy_dir_path(self) -> Path:
        return self.repo_root / self.policy_dir

    @property
    def node_index_file(self) -> Path:
        return self.repo_root / self.node_index_path

    @property
    def gate_logic_file(self) -> Path:
        return self.repo_root / self.gate_logic_path

    @property
    def descriptions_file(self) -> Path:
        return self.repo_root / self.descriptions_path

    @property
    def bundle_dir_path(self) -> Path:
        return self.repo_root / self.bundle_dir

    @property
    def bundle_dir_name(self) -> str:
        return Path(self.bundle_dir).name

    @property
    def conformance_dir_path(self) -> Path:
        return self.repo_root / self.conformance_dir

    @property
    def core_schema_file(self) -> Path:
        return self.repo_root / self.core_schema_path

    @property
    def schema_files(self) -> tuple[Path, ...]:
        return tuple(self.repo_root / p for p in self.schema_paths)


def _resolve_root(repo_root: Path | str | None = None) -> Path:
    if repo_root is not None:
        return Path(repo_root).resolve()
    from open_gaap_rules.paths import get_engine_root

    return get_engine_root()


def load_topics_document(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Load and Draft 2020-12 validate ``governance/topics.json``."""
    root = _resolve_root(repo_root)
    schema_path = root / "schemas" / "topics.schema.json"
    registry_path = root / "governance" / "topics.json"

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    doc = json.loads(registry_path.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(doc)
    return doc


def load_topics(
    status: str | None = "active",
    *,
    repo_root: Path | str | None = None,
) -> list[TopicConfig]:
    """Return validated topic configs sorted by ``order`` (filtered by ``status`` when given)."""
    root = _resolve_root(repo_root)
    doc = load_topics_document(root)

    seen_ids: set[str] = set()
    seen_orders: set[int] = set()
    configs: list[TopicConfig] = []

    for raw in doc["topics"]:
        tid = str(raw["id"])
        order = int(raw["order"])
        if tid in seen_ids:
            raise ValueError(f"Duplicate topic id '{tid}' in governance/topics.json.")
        if order in seen_orders:
            raise ValueError(f"Duplicate topic order '{order}' in governance/topics.json.")
        seen_ids.add(tid)
        seen_orders.add(order)

        cfg = TopicConfig(
            repo_root=root,
            id=tid,
            namespace=str(raw["namespace"]),
            code=str(raw["code"]),
            title=str(raw["title"]),
            short_title=str(raw["short_title"]),
            category=str(raw["category"]),
            maturity=str(raw["maturity"]),
            status=str(raw["status"]),
            order=order,
            root_node_id=str(raw["root_node_id"]),
            policy_dir=str(raw["policy_dir"]),
            node_index_path=str(raw["node_index_path"]),
            gate_logic_path=str(raw["gate_logic_path"]),
            descriptions_path=str(raw["descriptions_path"]),
            bundle_dir=str(raw["bundle_dir"]),
            conformance_dir=str(raw["conformance_dir"]),
            core_schema_path=str(raw["core_schema_path"]),
            schema_paths=tuple(str(p) for p in raw["schema_paths"]),
            policy_roots=tuple(str(r) for r in raw["policy_roots"]),
            bundle_scope=str(raw["bundle_scope"]),
            opa_source_paths=tuple(str(p) for p in raw["opa_source_paths"]),
            opa_entrypoints=tuple(str(e) for e in raw["opa_entrypoints"]),
            opa_extra_entrypoints=tuple(str(e) for e in raw.get("opa_extra_entrypoints", [])),
        )
        if status is None or cfg.status == status:
            configs.append(cfg)

    configs.sort(key=lambda c: c.order)
    return configs


def get_topic(
    topic_id: str,
    *,
    repo_root: Path | str | None = None,
) -> TopicConfig:
    """Look up a single topic config by ``id`` (case-insensitive) across all statuses."""
    norm = topic_id.strip().lower()
    for cfg in load_topics(status=None, repo_root=repo_root):
        if cfg.id == norm:
            return cfg
    valid = ", ".join(c.id for c in load_topics(status=None, repo_root=repo_root))
    raise ValueError(f"Unknown topic '{topic_id}'. Registered topics: {valid}.")


def active_topic_ids(*, repo_root: Path | str | None = None) -> tuple[str, ...]:
    """Return ordered tuple of active topic IDs from ``governance/topics.json``."""
    return tuple(cfg.id for cfg in load_topics(status="active", repo_root=repo_root))
