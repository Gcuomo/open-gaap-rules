"""CLI for validating ProposalBundle v1.0.0 JSON (or GitHub Issue Markdown),
enforcing contributor allowlist governance, and applying Tier A patches.

Usage:
    python scripts/validate_proposal_bundle.py --bundle proposal.json
    python scripts/validate_proposal_bundle.py --from-markdown issue_body.md --issue-author Gcuomo --markdown-out report.md
    python scripts/validate_proposal_bundle.py --from-markdown issue_body.md --issue-author Gcuomo --apply-tier-a
    python scripts/validate_proposal_bundle.py --check-moderator Gcuomo
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from open_gaap_rules.topics import active_topic_ids
from open_gaap_rules.verifiers.governance import (
    check_tier_a_moderator,
    check_tier_a_submitter,
    format_unauthorized_submitter_comment,
    load_contributors_allowlist,
)
from open_gaap_rules.verifiers.proposal_validator import (
    ValidationIssue,
    apply_tier_a_proposal,
    validate_proposal_bundle,
)

EXIT_UNAUTHORIZED_SUBMITTER = 2

_JSON_FENCE_RE = re.compile(r"```(?:json|jsonc)?\s*\r?\n(.*?)\r?\n```", re.DOTALL | re.IGNORECASE)


def extract_bundle_from_markdown(markdown_text: str) -> dict[str, Any]:
    """Extract the fenced JSON ProposalBundle block from a GitHub Issue body."""
    blocks = _JSON_FENCE_RE.findall(markdown_text)
    if not blocks:
        raise ValueError("No fenced ```json``` block found in markdown input.")

    parsed_candidates: list[dict[str, Any]] = []
    last_error: Exception | None = None
    for raw_block in blocks:
        try:
            obj = json.loads(raw_block.strip())
            if isinstance(obj, dict):
                parsed_candidates.append(obj)
        except json.JSONDecodeError as exc:
            last_error = exc

    if not parsed_candidates:
        raise ValueError(f"Failed to parse fenced JSON block: {last_error}")

    for candidate in parsed_candidates:
        if "proposal_id" in candidate or "tier" in candidate:
            return candidate
    return parsed_candidates[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a ProposalBundle v1.0.0 artifact, enforce contributor governance, and optionally apply Tier A patches."
    )
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--bundle", type=Path, help="Path to a ProposalBundle JSON file.")
    src_group.add_argument(
        "--from-markdown",
        type=Path,
        help="Path to a markdown file (e.g., GitHub Issue body) containing a fenced JSON ProposalBundle.",
    )
    src_group.add_argument(
        "--check-moderator",
        type=str,
        help="Verify that the given GitHub actor is an active tier_a_moderator in governance/contributors.json.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory (default: open-gaap-rules root).",
    )
    parser.add_argument(
        "--issue-author",
        type=str,
        default=None,
        help="Authenticated GitHub issue author login (enforces Tier A allowlist and anti-spoofing).",
    )
    parser.add_argument(
        "--governance-out",
        type=Path,
        default=None,
        help="Optional path to write structured contributor governance check JSON.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write the JSON validation report.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to write the Markdown Moderator Report.",
    )
    parser.add_argument(
        "--apply-tier-a",
        action="store_true",
        help="Apply validated TIER_A_TEXT_PATCH edits to metadata descriptions or knowledge cards.",
    )
    args = parser.parse_args(argv)

    # Moderator-only governance check mode
    if args.check_moderator is not None:
        allowlist = load_contributors_allowlist(args.repo_root)
        res = check_tier_a_moderator(allowlist, actor=args.check_moderator)
        if args.governance_out is not None:
            args.governance_out.parent.mkdir(parents=True, exist_ok=True)
            args.governance_out.write_text(
                json.dumps(res.to_dict(), indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
        if not res.allowed:
            print(f"[FAIL] {res.code}: {res.reason}", file=sys.stderr)
            return 1
        print(f"[PASS] {res.code}: {res.reason}")
        return 0

    try:
        if args.bundle is not None:
            bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
        else:
            bundle = extract_bundle_from_markdown(
                args.from_markdown.read_text(encoding="utf-8")
            )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err_md = (
            "## Proposal Moderation Report — `FAIL`\n\n"
            f"- **`BUNDLE_PARSE_ERROR`**: {exc}\n"
        )
        if args.markdown_out is not None:
            args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
            args.markdown_out.write_text(err_md, encoding="utf-8", newline="\n")
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    # Contributor allowlist & anti-spoofing check when --issue-author is supplied
    gov_result = None
    if args.issue_author is not None:
        allowlist = load_contributors_allowlist(args.repo_root)
        topic = str(bundle.get("topic", ""))
        submitted_by = bundle.get("submitted_by")
        claimed_handle = (
            str(submitted_by.get("github_handle"))
            if isinstance(submitted_by, dict) and isinstance(submitted_by.get("github_handle"), str)
            else None
        )
        gov_result = check_tier_a_submitter(
            allowlist,
            issue_author=args.issue_author,
            topic=topic,
            claimed_handle=claimed_handle,
            active_topics=active_topic_ids(repo_root=args.repo_root),
        )
        gov_payload = gov_result.to_dict()
        if gov_result.is_unauthorized_submitter:
            comment_md = format_unauthorized_submitter_comment(
                args.issue_author, topic, gov_result
            )
            gov_payload["comment_markdown"] = comment_md
            if args.governance_out is not None:
                args.governance_out.parent.mkdir(parents=True, exist_ok=True)
                args.governance_out.write_text(
                    json.dumps(gov_payload, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                    newline="\n",
                )
            if args.markdown_out is not None:
                args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
                args.markdown_out.write_text(comment_md, encoding="utf-8", newline="\n")
            print(comment_md)
            return EXIT_UNAUTHORIZED_SUBMITTER
        if args.governance_out is not None:
            args.governance_out.parent.mkdir(parents=True, exist_ok=True)
            args.governance_out.write_text(
                json.dumps(gov_payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )

    report = validate_proposal_bundle(bundle, args.repo_root)

    if gov_result is not None:
        if gov_result.code == "SPOOFED_GITHUB_HANDLE":
            report.errors.append(
                ValidationIssue(
                    code="SPOOFED_GITHUB_HANDLE",
                    path="$.submitted_by.github_handle",
                    message=gov_result.reason,
                )
            )
            report.checks["contributor_governance"] = "FAIL"
            report.valid = False
        else:
            report.checks["contributor_governance"] = "PASS"

    md_text = report.to_markdown()

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md_text, encoding="utf-8", newline="\n")

    print(md_text)

    if not report.valid:
        return 1

    if args.apply_tier_a:
        if report.tier != "TIER_A_TEXT_PATCH":
            print(
                "[FAIL] --apply-tier-a is strictly restricted to TIER_A_TEXT_PATCH proposals. "
                "Tier B structural proposals require maintainer Rego review.",
                file=sys.stderr,
            )
            return 1
        touched = apply_tier_a_proposal(bundle, args.repo_root, dry_run=False)
        print(f"Applied Tier A proposal '{report.proposal_id}' to: {', '.join(touched)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
