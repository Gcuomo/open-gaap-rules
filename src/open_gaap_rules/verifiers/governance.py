"""Contributor Allowlist & Anti-Spoofing Governance Verifier.

Reads ``governance/contributors.json`` from the repository root (validated against
``schemas/contributors.schema.json``) and enforces case-insensitive GitHub handle
authorization for Tier A proposal submission, anti-spoofing, and moderation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from jsonschema import Draft202012Validator

ACCESS_REQUEST_URL = (
    "https://github.com/Gcuomo/open-gaap-rules/issues/new"
    "?template=contributor-access-request.yml"
)
UNAUTHORIZED_LABEL = "status:contributor-access-required"

_UNAUTHORIZED_CODES: frozenset[str] = frozenset(
    {
        "NOT_ALLOWLISTED",
        "CONTRIBUTOR_INACTIVE",
        "MISSING_SUBMITTER_ROLE",
        "TOPIC_NOT_AUTHORIZED",
    }
)


@dataclass(frozen=True)
class GovernanceCheckResult:
    """Result of evaluating a contributor or moderator governance rule."""

    allowed: bool
    code: str
    reason: str
    matched_handle: str | None = None

    @property
    def is_unauthorized_submitter(self) -> bool:
        """True when the authenticated issue author lacks allowlist access (triggers polite close)."""
        return (not self.allowed) and (self.code in _UNAUTHORIZED_CODES)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "code": self.code,
            "reason": self.reason,
            "matched_handle": self.matched_handle,
            "unauthorized_submitter": self.is_unauthorized_submitter,
        }


def normalize_github_handle(handle: str) -> str:
    """Normalize a GitHub handle for case-insensitive comparison."""
    return handle.strip().lstrip("@").lower()


def load_contributors_allowlist(repo_root: Path | str) -> dict[str, Any]:
    """Load and Draft 2020-12 validate ``governance/contributors.json``."""
    root = Path(repo_root).resolve()
    schema_path = root / "schemas" / "contributors.schema.json"
    allowlist_path = root / "governance" / "contributors.json"

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    allowlist = json.loads(allowlist_path.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(allowlist)
    return allowlist


def find_contributor(
    allowlist: Mapping[str, Any],
    github_handle: str,
) -> dict[str, Any] | None:
    """Look up a contributor entry case-insensitively by GitHub handle."""
    target = normalize_github_handle(github_handle)
    if not target:
        return None
    for entry in allowlist.get("contributors", []):
        if normalize_github_handle(str(entry.get("github_handle", ""))) == target:
            return dict(entry)
    return None


def check_tier_a_submitter(
    allowlist: Mapping[str, Any],
    *,
    issue_author: str,
    topic: str,
    claimed_handle: str | None = None,
    active_topics: Iterable[str] | None = None,
) -> GovernanceCheckResult:
    """Validate that an authenticated issue author may submit a Tier A proposal for ``topic``.

    Enforces:
    1. When ``active_topics`` is supplied, ``topic`` must be an active topic in ``governance/topics.json``.
    2. Authenticated ``issue_author`` exists in allowlist (case-insensitive).
    3. Entry is ``active: true``.
    4. Entry holds role ``tier_a_submitter``.
    5. Entry is authorized for ``topic``.
    6. Anti-spoofing: ``claimed_handle`` (``submitted_by.github_handle``), when provided,
       matches ``issue_author`` (case-insensitive).
    """
    topic_norm = topic.strip().lower()
    if active_topics is not None:
        active_set = {str(t).strip().lower() for t in active_topics}
        if not topic_norm or topic_norm not in active_set:
            return GovernanceCheckResult(
                allowed=False,
                code="INACTIVE_OR_UNKNOWN_TOPIC",
                reason=(
                    f"Topic '{topic}' is not an active topic in governance/topics.json "
                    f"(active topics: {sorted(active_set)})."
                ),
            )

    author_norm = normalize_github_handle(issue_author)
    if not author_norm:
        return GovernanceCheckResult(
            allowed=False,
            code="NOT_ALLOWLISTED",
            reason="Authenticated GitHub issue author is empty or missing.",
        )

    entry = find_contributor(allowlist, issue_author)
    if entry is None:
        return GovernanceCheckResult(
            allowed=False,
            code="NOT_ALLOWLISTED",
            reason=f"GitHub user '@{issue_author}' is not on the approved contributor allowlist.",
        )

    canonical = str(entry["github_handle"])
    if entry.get("active") is not True:
        return GovernanceCheckResult(
            allowed=False,
            code="CONTRIBUTOR_INACTIVE",
            reason=f"Contributor '@{canonical}' is currently inactive in governance/contributors.json.",
            matched_handle=canonical,
        )

    roles = set(entry.get("roles", []))
    if "tier_a_submitter" not in roles:
        return GovernanceCheckResult(
            allowed=False,
            code="MISSING_SUBMITTER_ROLE",
            reason=f"Contributor '@{canonical}' does not hold the 'tier_a_submitter' role.",
            matched_handle=canonical,
        )

    topics = {str(t).strip().lower() for t in entry.get("topics", [])}
    if topic_norm and topic_norm not in topics:
        return GovernanceCheckResult(
            allowed=False,
            code="TOPIC_NOT_AUTHORIZED",
            reason=(
                f"Contributor '@{canonical}' is not authorized for topic '{topic_norm}' "
                f"(allowed topics: {sorted(topics)})."
            ),
            matched_handle=canonical,
        )

    if claimed_handle is not None:
        claimed_norm = normalize_github_handle(claimed_handle)
        if claimed_norm != author_norm:
            return GovernanceCheckResult(
                allowed=False,
                code="SPOOFED_GITHUB_HANDLE",
                reason=(
                    f"Anti-spoofing failure: payload submitted_by.github_handle ('{claimed_handle}') "
                    f"does not match authenticated GitHub issue author ('{issue_author}')."
                ),
                matched_handle=canonical,
            )

    return GovernanceCheckResult(
        allowed=True,
        code="AUTHORIZED",
        reason=f"Contributor '@{canonical}' is authorized for Tier A submissions on '{topic_norm}'.",
        matched_handle=canonical,
    )


def check_tier_a_moderator(
    allowlist: Mapping[str, Any],
    *,
    actor: str,
) -> GovernanceCheckResult:
    """Validate that ``actor`` (``github.actor``) is an active ``tier_a_moderator``."""
    actor_norm = normalize_github_handle(actor)
    if not actor_norm:
        return GovernanceCheckResult(
            allowed=False,
            code="NOT_ALLOWLISTED",
            reason="Authenticated GitHub actor is empty or missing.",
        )

    entry = find_contributor(allowlist, actor)
    if entry is None:
        return GovernanceCheckResult(
            allowed=False,
            code="NOT_ALLOWLISTED",
            reason=f"GitHub actor '@{actor}' is not on the approved contributor allowlist.",
        )

    canonical = str(entry["github_handle"])
    if entry.get("active") is not True:
        return GovernanceCheckResult(
            allowed=False,
            code="CONTRIBUTOR_INACTIVE",
            reason=f"Moderator '@{canonical}' is inactive in governance/contributors.json.",
            matched_handle=canonical,
        )

    roles = set(entry.get("roles", []))
    if "tier_a_moderator" not in roles:
        return GovernanceCheckResult(
            allowed=False,
            code="MISSING_MODERATOR_ROLE",
            reason=f"Contributor '@{canonical}' does not hold the 'tier_a_moderator' role.",
            matched_handle=canonical,
        )

    return GovernanceCheckResult(
        allowed=True,
        code="AUTHORIZED",
        reason=f"Moderator '@{canonical}' is authorized to approve and apply Tier A proposals.",
        matched_handle=canonical,
    )


def format_unauthorized_submitter_comment(
    issue_author: str,
    topic: str,
    result: GovernanceCheckResult,
) -> str:
    """Format a polite automated comment directing unauthorized submitters to request access."""
    return (
        f"Thank you for your interest in contributing to **open-gaap-rules**, @{issue_author}.\n\n"
        f"Automated proposal intake for `{topic or 'this topic'}` is currently restricted to approved "
        "allowlist contributors to protect clean-room IP provenance and accounting review integrity.\n\n"
        f"- **Reason:** {result.reason}\n"
        f"- **Request Access:** Please submit a [Contributor Access Request]({ACCESS_REQUEST_URL}) "
        "and a maintainer will review your request.\n\n"
        "This issue has been labeled `status:contributor-access-required` and closed as `not_planned` "
        "without applying changes.\n"
    )
