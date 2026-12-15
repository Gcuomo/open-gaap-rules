"""CLI for validating ProposalBundle v1.0.0 JSON (or GitHub Issue Markdown) and applying Tier A patches.

Usage:
    python scripts/validate_proposal_bundle.py --bundle proposal.json
    python scripts/validate_proposal_bundle.py --from-markdown issue_body.md --markdown-out report.md
    python scripts/validate_proposal_bundle.py --from-markdown issue_body.md --apply-tier-a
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

from open_gaap_rules.verifiers.proposal_validator import (
    apply_tier_a_proposal,
    validate_proposal_bundle,
)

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
        description="Validate a ProposalBundle v1.0.0 artifact and optionally apply Tier A patches."
    )
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--bundle", type=Path, help="Path to a ProposalBundle JSON file.")
    src_group.add_argument(
        "--from-markdown",
        type=Path,
        help="Path to a markdown file (e.g., GitHub Issue body) containing a fenced JSON ProposalBundle.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory (default: open-gaap-rules root).",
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

    report = validate_proposal_bundle(bundle, args.repo_root)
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
