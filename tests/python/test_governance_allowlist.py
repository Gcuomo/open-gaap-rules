"""Tests for version-controlled contributor allowlist governance, anti-spoofing, and CLI integration."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from open_gaap_rules.paths import active_topic_ids, get_engine_paths
from open_gaap_rules.verifiers.governance import (
    ACCESS_REQUEST_URL,
    check_tier_a_moderator,
    check_tier_a_submitter,
    format_unauthorized_submitter_comment,
    load_contributors_allowlist,
)

REPO_ROOT = get_engine_paths().engine_root


def _sample_allowlist() -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "contributors": [
            {
                "github_handle": "Gcuomo",
                "roles": ["tier_a_submitter", "tier_a_moderator", "schema_maintainer"],
                "topics": ["asc606", "asc842"],
                "active": True,
                "added_at": "2026-12-15",
            },
            {
                "github_handle": "Asc606OnlyUser",
                "roles": ["tier_a_submitter"],
                "topics": ["asc606"],
                "active": True,
                "added_at": "2026-12-15",
            },
            {
                "github_handle": "InactiveCPA",
                "roles": ["tier_a_submitter", "tier_a_moderator"],
                "topics": ["asc606", "asc842"],
                "active": False,
                "added_at": "2026-12-15",
            },
            {
                "github_handle": "ModOnlyUser",
                "roles": ["tier_a_moderator"],
                "topics": ["asc606", "asc842"],
                "active": True,
                "added_at": "2026-12-15",
            },
        ],
    }


def _valid_tier_a_bundle(github_handle: str = "Gcuomo", topic: str = "asc842") -> dict[str, Any]:
    head_sha = (
        subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"], text=True
        ).strip()
    )
    manifest_sha = hashlib.sha256(
        (REPO_ROOT / "dist" / f"{topic}-bundle" / "tree_manifest.json").read_bytes()
    ).hexdigest()
    return {
        "schema_version": "1.0.0",
        "proposal_id": "prop-govtest01",
        "tier": "TIER_A_TEXT_PATCH",
        "topic": topic,
        "base_engine_git_sha": head_sha,
        "base_manifest_sha256": manifest_sha,
        "submitted_by": {
            "github_handle": github_handle,
            "display_credit": "Governance Test",
        },
        "clean_room_attestation": {
            "original_work_confirmed": True,
            "no_copyrighted_prose_confirmed": True,
        },
        "summary": "Clarify build-to-suit goal phrasing.",
        "rationale": "Improves plain-English clarity without external prose.",
        "authority_pointers": ["ASC 842-40-55-5"],
        "tier_a_patches": [
            {
                "patch_type": "EDIT_DESCRIPTION_FIELD",
                "node_id": "ASC842-G007",
                "field": "goal",
                "new_value": "Determine whether the lessee controls the asset during construction before commencement.",
            }
        ],
    }


def test_repo_contributors_json_conforms_to_schema_and_seeds_gcuomo() -> None:
    schema = json.loads(
        (REPO_ROOT / "schemas" / "contributors.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)

    allowlist = load_contributors_allowlist(REPO_ROOT)
    Draft202012Validator(schema).validate(allowlist)

    assert allowlist["schema_version"] == "1.0.0"
    gcuomo = next(
        (c for c in allowlist["contributors"] if c["github_handle"] == "Gcuomo"), None
    )
    assert gcuomo is not None
    assert gcuomo["active"] is True
    assert set(gcuomo["roles"]) == {
        "tier_a_submitter",
        "tier_a_moderator",
        "schema_maintainer",
    }
    assert set(gcuomo["topics"]) == set(active_topic_ids(repo_root=REPO_ROOT))


def test_submitter_authorized_and_case_insensitive_matching() -> None:
    allowlist = _sample_allowlist()
    for author, claimed in (
        ("Gcuomo", "Gcuomo"),
        ("gcuomo", "GCUOMO"),
        ("@gcuomo", "gcuomo"),
    ):
        res = check_tier_a_submitter(
            allowlist, issue_author=author, topic="asc842", claimed_handle=claimed
        )
        assert res.allowed is True
        assert res.code == "AUTHORIZED"
        assert res.matched_handle == "Gcuomo"
        assert res.is_unauthorized_submitter is False


def test_submitter_rejected_for_unknown_inactive_missing_role_or_topic() -> None:
    allowlist = _sample_allowlist()

    # Unknown user
    r_unknown = check_tier_a_submitter(
        allowlist, issue_author="random-user", topic="asc606", claimed_handle="random-user"
    )
    assert r_unknown.allowed is False
    assert r_unknown.code == "NOT_ALLOWLISTED"
    assert r_unknown.is_unauthorized_submitter is True
    comment = format_unauthorized_submitter_comment("random-user", "asc606", r_unknown)
    assert ACCESS_REQUEST_URL in comment
    assert "status:contributor-access-required" in comment

    # Inactive contributor
    r_inactive = check_tier_a_submitter(
        allowlist, issue_author="inactivecpa", topic="asc606", claimed_handle="InactiveCPA"
    )
    assert r_inactive.allowed is False
    assert r_inactive.code == "CONTRIBUTOR_INACTIVE"
    assert r_inactive.is_unauthorized_submitter is True

    # Missing topic scope (only authorized for asc606, submitting asc842)
    r_topic = check_tier_a_submitter(
        allowlist, issue_author="asc606onlyuser", topic="asc842", claimed_handle="Asc606OnlyUser"
    )
    assert r_topic.allowed is False
    assert r_topic.code == "TOPIC_NOT_AUTHORIZED"
    assert r_topic.is_unauthorized_submitter is True

    # Missing tier_a_submitter role
    r_role = check_tier_a_submitter(
        allowlist, issue_author="ModOnlyUser", topic="asc606", claimed_handle="ModOnlyUser"
    )
    assert r_role.allowed is False
    assert r_role.code == "MISSING_SUBMITTER_ROLE"
    assert r_role.is_unauthorized_submitter is True


def test_submitter_spoofed_github_handle_fails_stage2_hard() -> None:
    allowlist = _sample_allowlist()
    res = check_tier_a_submitter(
        allowlist,
        issue_author="Asc606OnlyUser",
        topic="asc606",
        claimed_handle="Gcuomo",
    )
    assert res.allowed is False
    assert res.code == "SPOOFED_GITHUB_HANDLE"
    assert res.is_unauthorized_submitter is False
    assert "Anti-spoofing" in res.reason


def test_moderator_authorization_and_rejections() -> None:
    allowlist = _sample_allowlist()

    # Authorized moderator (case-insensitive)
    r_ok = check_tier_a_moderator(allowlist, actor="gcuomo")
    assert r_ok.allowed is True
    assert r_ok.code == "AUTHORIZED"
    assert r_ok.matched_handle == "Gcuomo"

    # Submitter without moderator role
    r_no_role = check_tier_a_moderator(allowlist, actor="Asc606OnlyUser")
    assert r_no_role.allowed is False
    assert r_no_role.code == "MISSING_MODERATOR_ROLE"

    # Inactive moderator
    r_inactive = check_tier_a_moderator(allowlist, actor="InactiveCPA")
    assert r_inactive.allowed is False
    assert r_inactive.code == "CONTRIBUTOR_INACTIVE"

    # Unknown actor
    r_unknown = check_tier_a_moderator(allowlist, actor="unlisted-mod")
    assert r_unknown.allowed is False
    assert r_unknown.code == "NOT_ALLOWLISTED"


def test_cli_governance_integration_authorized_unauthorized_spoofed_and_moderator(
    tmp_path: Path,
) -> None:
    script = str(REPO_ROOT / "scripts" / "validate_proposal_bundle.py")

    # 1. Authorized moderator check
    p_mod_ok = subprocess.run(
        [sys.executable, script, "--check-moderator", "gcuomo"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_mod_ok.returncode == 0, p_mod_ok.stderr

    # 2. Unauthorized moderator check
    p_mod_fail = subprocess.run(
        [sys.executable, script, "--check-moderator", "unlisted-actor"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_mod_fail.returncode == 1

    # 3. Authorized submitter with case-insensitive matching handle
    valid_md = tmp_path / "valid.md"
    valid_md.write_text(
        "```json\n" + json.dumps(_valid_tier_a_bundle("gcuomo")) + "\n```\n",
        encoding="utf-8",
    )
    p_ok = subprocess.run(
        [
            sys.executable,
            script,
            "--from-markdown",
            str(valid_md),
            "--issue-author",
            "Gcuomo",
            "--governance-out",
            str(tmp_path / "gov_ok.json"),
            "--json-out",
            str(tmp_path / "rep_ok.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_ok.returncode == 0, p_ok.stdout + p_ok.stderr
    assert json.loads((tmp_path / "rep_ok.json").read_text(encoding="utf-8"))["checks"]["contributor_governance"] == "PASS"

    # 4. Unauthorized submitter exits 2 with polite access-request comment
    unauth_md = tmp_path / "unauth.md"
    unauth_md.write_text(
        "```json\n" + json.dumps(_valid_tier_a_bundle("stranger")) + "\n```\n",
        encoding="utf-8",
    )
    p_unauth = subprocess.run(
        [
            sys.executable,
            script,
            "--from-markdown",
            str(unauth_md),
            "--issue-author",
            "stranger",
            "--governance-out",
            str(tmp_path / "gov_unauth.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_unauth.returncode == 2
    gov_unauth = json.loads((tmp_path / "gov_unauth.json").read_text(encoding="utf-8"))
    assert gov_unauth["unauthorized_submitter"] is True
    assert ACCESS_REQUEST_URL in gov_unauth["comment_markdown"]

    # 5. Spoofed submitted_by.github_handle exits 1 with SPOOFED_GITHUB_HANDLE error
    spoof_md = tmp_path / "spoof.md"
    spoof_md.write_text(
        "```json\n" + json.dumps(_valid_tier_a_bundle("someone-else")) + "\n```\n",
        encoding="utf-8",
    )
    p_spoof = subprocess.run(
        [
            sys.executable,
            script,
            "--from-markdown",
            str(spoof_md),
            "--issue-author",
            "Gcuomo",
            "--json-out",
            str(tmp_path / "rep_spoof.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_spoof.returncode == 1
    rep_spoof = json.loads((tmp_path / "rep_spoof.json").read_text(encoding="utf-8"))
    assert rep_spoof["valid"] is False
    assert any(e["code"] == "SPOOFED_GITHUB_HANDLE" for e in rep_spoof["errors"])


def test_github_governance_artifacts_exist_and_keep_blank_issues_enabled() -> None:
    codeowners = (REPO_ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    for path in ("/governance/", "/schemas/", "/policy/", "/.github/workflows/"):
        assert f"{path} @Gcuomo" in codeowners

    form_text = (
        REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "contributor-access-request.yml"
    ).read_text(encoding="utf-8")
    assert "name: Contributor Access Request" in form_text
    assert 'labels: ["governance:access-request"]' in form_text

    config_path = REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "config.yml"
    if config_path.exists():
        cfg = config_path.read_text(encoding="utf-8")
        assert "blank_issues_enabled: false" not in cfg.lower()

    notify_wf = (
        REPO_ROOT / ".github" / "workflows" / "notify-web-deploy.yml"
    ).read_text(encoding="utf-8")
    assert "governance/contributors.json" in notify_wf
