"""Multi-layer clean-room Knowledge Card loader anchored by immutable node IDs.

Loads and validates advisory knowledge cards across deterministic precedence layers:
1. Public general baseline (``knowledge/general/``)
2. Optional public industry packs (``knowledge/industries/<industry>/``)
3. Optional runtime external/private overlay directories (``extra_dirs``)

Supports automatic ``DEPRECATED -> superseded_by`` forwarding via
``metadata/asc606_node_index.json`` and token-efficient ``format_agent_hints``
formatting for downstream LLM extraction or Pass-2 IRAC+ prompt injection.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from jsonschema import Draft202012Validator

from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.topics import load_topics

VALID_INDUSTRIES: frozenset[str] = frozenset(
    {
        "GENERAL",
        "ENTERPRISE_SAAS",
        "CYBERSECURITY",
        "AEROSPACE_DEFENSE",
        "INDUSTRIAL_MANUFACTURING",
        "PHARMA_LIFE_SCIENCES",
        "MARKETPLACE_CHANNEL",
    }
)


class KnowledgeBaseLoader:
    """Layered, schema-validated reader for advisory CPA knowledge cards."""

    def __init__(
        self,
        *,
        knowledge_root: Path | str | None = None,
        node_index_path: Path | str | None = None,
        extra_dirs: Sequence[Path | str] = (),
    ) -> None:
        paths = get_engine_paths()
        self.knowledge_root = (
            Path(knowledge_root).resolve()
            if knowledge_root is not None
            else paths.knowledge_dir
        )
        self.node_index_path = (
            Path(node_index_path).resolve()
            if node_index_path is not None
            else None
        )
        self._default_node_index_paths = tuple(
            cfg.node_index_file for cfg in load_topics(status="active")
        )
        self.extra_dirs = [Path(d).resolve() for d in extra_dirs]
        self._card_schema = json.loads(
            paths.knowledge_card_schema.read_text(encoding="utf-8")
        )
        self._validator = Draft202012Validator(self._card_schema)
        self._deprecated_redirects = self._load_deprecated_redirects()
        self._cards_by_kb_id: dict[str, dict[str, Any]] = {}
        self._layer_priority: dict[str, int] = {}
        self._load_all_layers()

    def _load_deprecated_redirects(self) -> dict[str, list[str]]:
        index_paths = (
            (self.node_index_path,)
            if self.node_index_path is not None
            else self._default_node_index_paths
        )
        redirects: dict[str, list[str]] = {}
        for idx_path in index_paths:
            if not idx_path.exists():
                continue
            doc = json.loads(idx_path.read_text(encoding="utf-8"))
            for collection in (doc.get("nodes", []), doc.get("leaves", [])):
                for rec in collection:
                    if rec.get("status") == "DEPRECATED":
                        targets = [str(t) for t in rec.get("superseded_by", []) if t]
                        if targets:
                            redirects[str(rec["node_id"])] = targets
        return redirects

    def _load_dir(self, directory: Path, *, priority: int) -> None:
        if not directory.is_dir():
            return
        for card_file in sorted(directory.rglob("*.json")):
            card = json.loads(card_file.read_text(encoding="utf-8"))
            self._validator.validate(card)
            kb_id = str(card["kb_id"])
            # Higher priority layers cleanly override same kb_id if present
            self._cards_by_kb_id[kb_id] = card
            self._layer_priority[kb_id] = priority

    def _load_all_layers(self) -> None:
        # Layer 1: Public general baseline
        self._load_dir(self.knowledge_root / "general", priority=10)
        # Layer 2: Optional public industry packs
        industries_root = self.knowledge_root / "industries"
        if industries_root.is_dir():
            for subdir in sorted(industries_root.iterdir()):
                if subdir.is_dir():
                    self._load_dir(subdir, priority=20)
        # Layer 3: Optional external/private overlay directories (in caller order)
        for idx, extra_dir in enumerate(self.extra_dirs):
            self._load_dir(extra_dir, priority=30 + idx)

    def resolve_active_node_ids(self, node_id: str) -> list[str]:
        """Follow ``DEPRECATED -> superseded_by`` chains with cycle protection."""
        visited: set[str] = set()
        resolved: list[str] = []
        queue = [node_id]
        while queue:
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            targets = self._deprecated_redirects.get(current)
            if targets:
                queue.extend(targets)
            else:
                resolved.append(current)
        return resolved

    def get_all_active_cards(
        self,
        *,
        namespace: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return all active loaded cards sorted deterministically by (node_id, kb_id).

        When ``namespace`` is provided (e.g., ``"ASC606"`` or ``"ASC842"``), restricts
        results strictly to cards whose ``node_id`` starts with ``"<NAMESPACE>-"``.
        """
        prefix = f"{namespace.strip().upper()}-" if namespace else None
        active = [
            card
            for card in self._cards_by_kb_id.values()
            if card.get("status") == "ACTIVE"
            and (prefix is None or str(card["node_id"]).startswith(prefix))
        ]
        active.sort(key=lambda c: (str(c["node_id"]), str(c["kb_id"])))
        return active

    def get_cards_for_node(
        self,
        node_id: str,
        *,
        industries: Sequence[str] | None = None,
        include_general: bool = True,
    ) -> list[dict[str, Any]]:
        """Return matching active knowledge cards for ``node_id`` in layer precedence order.

        If ``node_id`` is marked ``DEPRECATED`` in ``metadata/asc606_node_index.json``,
        automatically resolves cards attached to its ``superseded_by`` target(s).
        """
        target_ids = set(self.resolve_active_node_ids(node_id))
        requested_industries = (
            {i.strip().upper() for i in industries if i.strip()}
            if industries is not None
            else None
        )

        matched: list[tuple[int, int, str, dict[str, Any]]] = []
        for kb_id, card in self._cards_by_kb_id.items():
            if card.get("status") != "ACTIVE":
                continue
            if card["node_id"] not in target_ids:
                continue
            card_scopes = set(card.get("industry_scope", []))
            if requested_industries is not None:
                industry_hit = bool(card_scopes.intersection(requested_industries))
                general_hit = include_general and ("GENERAL" in card_scopes)
                if not (industry_hit or general_hit):
                    continue
                # Sort industry-specific matches ahead of general fallback within same layer
                specificity = 0 if industry_hit else 1
            else:
                if not include_general and card_scopes == {"GENERAL"}:
                    continue
                specificity = 1 if "GENERAL" in card_scopes else 0

            # Higher layer priority (external overlays > industry packs > general) sorted first
            layer_rank = -self._layer_priority.get(kb_id, 0)
            matched.append((layer_rank, specificity, kb_id, card))

        matched.sort(key=lambda item: (item[0], item[1], item[2]))
        return [item[3] for item in matched]

    def format_agent_hints(
        self,
        node_ids: Sequence[str],
        *,
        industries: Sequence[str] | None = None,
        include_general: bool = True,
    ) -> str:
        """Render a compact, token-efficient advisory prompt block keyed by ``node_id``."""
        sections: list[str] = []
        seen_kb_ids: set[str] = set()
        for raw_nid in node_ids:
            cards = self.get_cards_for_node(
                raw_nid,
                industries=industries,
                include_general=include_general,
            )
            for card in cards:
                kb_id = str(card["kb_id"])
                if kb_id in seen_kb_ids:
                    continue
                seen_kb_ids.add(kb_id)
                scopes = ",".join(card["industry_scope"])
                traps = "; ".join(card.get("common_traps", []))
                line = (
                    f"[{card['node_id']} | {kb_id} | {scopes}] "
                    f"{card['title']}: {card['agent_prompt_hint']}"
                )
                if traps:
                    line += f" Traps: {traps}"
                sections.append(line)
        return "\n".join(sections)
