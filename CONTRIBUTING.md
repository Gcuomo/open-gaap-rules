# Contributing to `open-gaap-rules`

Thank you for contributing to `open-gaap-rules`. This repository maintains an Apache-2.0, clean-room U.S. GAAP rules engine built with Draft 2020-12 JSON Schemas, isolated OPA Rego v1 topic engines, exact Python `Decimal` calculators, and deterministic verifiers.

## 1. Allowlist Governance & Onboarding

Automated proposal intake and moderation are governed by the version-controlled allowlist in [`governance/contributors.json`](governance/contributors.json) (validated against [`schemas/contributors.schema.json`](schemas/contributors.schema.json)).

- **Request Access:** Submit the [Contributor Access Request Issue Form](https://github.com/Gcuomo/open-gaap-rules/issues/new?template=contributor-access-request.yml) specifying your GitHub handle, target topic(s) (or upcoming topics in the background field), requested contribution tier, and clean-room attestation.
- **Topic Registry:** Active and planned standards—including FASB `category` and `maturity`—are registered in [`governance/topics.json`](governance/topics.json).
- **Anti-Spoofing:** Automated Tier A moderation verifies that the authenticated GitHub issue author matches `submitted_by.github_handle` and holds active scope for the target topic.

## 2. Contribution Tiers (Tier A vs. Tier B/C)

- **Tier A — Web-Assisted Metadata, Descriptions & Knowledge Cards:**
  - Scoped strictly to `metadata/<topic>_descriptions.json` and `knowledge/general/KB-*.json`.
  - Submitted via structured `ProposalBundle` issues (typically from the companion web explorer), validated automatically by Stage 2 CI, and applied via automated PR once a `tier_a_moderator` applies `mod-approved-tier-a`.
  - Never modifies Rego policy logic, JSON Schemas, or `policy.wasm` binaries.
- **Tier B/C — Rego Policy Gates, Schemas & Conformance Vectors (Pull Requests):**
  - Covers new or modified Rego rules (`rego/usgaap/<topic>/`), Draft 2020-12 observable primitive schemas (`schemas/`), declarative gate logic (`metadata/<topic>_gate_logic.json`), Meta Router handoffs (`rego/usgaap/meta/precedence.rego`), `Decimal` calculators, and conformance test vectors (`examples/conformance/`).
  - Submitted on a feature branch via Pull Request and reviewed by `schema_maintainer` / `CODEOWNERS` after passing all CI gates.

## 3. Non-Negotiable Clean-Room IP Rules

1. **Zero Copyrighted Prose:** Never copy, scrape, or paraphrase text from the FASB Accounting Standards Codification, IFRS Standards, or Big 4 accounting guides into any `.json`, `.rego`, `.py`, or `.md` file.
2. **Structured Bare Pointers Only:** Authoritative citations (e.g., `"ASC 606-10-25-12(b)"`, `"ASC 842-10-15-3"`, `"ASU 2025-04"`) are restricted strictly to structured pointer fields (`bare_asc_pointers`, `authority_pointers`, `linked_asc_pointers`, `data/asc_active_registry.json`) and must never leak into pointer-blind node descriptions (`what_it_is`, `why_it_matters`, `goal`, `display_label`, `predicate_label`).
3. **Observable Primitives Only:** Model inputs using quote-verifiable contract, ERP, billing, legal, HR, or engineering facts annotated with `x-epistemic-tier` and `x-discovery-source`—never derived GAAP conclusion booleans or embedded option-pricing/DCF math.
4. **Strict Topic Isolation:** Topic Rego packages (`rego/usgaap/<topic>/`) must never directly import another topic's Rego package; route cross-topic delegation through `rego/usgaap/meta/precedence.rego` and structured handoffs.

## 4. Provenance Tiers & CPA Review Workflow

Every node description and Knowledge Card declares transparent provenance:

| Artifact | AI-Seeded Initial Draft | Human CPA Reviewed / Authored |
| :--- | :--- | :--- |
| Node descriptions (`metadata/*_descriptions.json`) | `REGO_DERIVED_AI_DRAFT` | `CPA_REVIEWED` / `HUMAN_CPA_REVIEWED` / `ORIGINAL_CPA_AUTHORED` |
| Knowledge Cards (`knowledge/general/KB-*.json`) | `AI_DRAFT_SEED` | `ORIGINAL_CPA_AUTHORED` (or `PUBLIC_DOMAIN_US_GOV`) |

**How CPAs Claim Drafts for Review:**
1. Inspect any topic at `maturity: "v0.1_draft"` in `governance/topics.json` or filter for `REGO_DERIVED_AI_DRAFT` node descriptions and `AI_DRAFT_SEED` Knowledge Cards.
2. Submit a Tier A proposal (or direct PR for batch reviews) refining the plain-English operational wording while preserving zero Codification citations in description prose.
3. Upon moderator approval, reviewed descriptions promote from `REGO_DERIVED_AI_DRAFT` to `CPA_REVIEWED`, and CPA-verified Knowledge Cards promote from `AI_DRAFT_SEED` to `ORIGINAL_CPA_AUTHORED`. Once a topic's gates and Knowledge Cards complete CPA sign-off, maintainers update its `maturity` in `governance/topics.json` (`v0.1_draft` -> `cpa_reviewed` -> `production`).

## 5. Mandatory Pre-PR Verification Checks

All checks below must exit `0` with zero warnings or IP violations before opening a PR (on Linux/macOS, invoke `opa` directly instead of `wsl opa`):

```powershell
# 1. Strict Rego v1 syntax & type check
wsl opa check --strict rego/ tests/rego/

# 2. Full OPA Rego unit test suite
wsl opa test data/ rego/ tests/rego/ -v

# 3. Python schema, calculator, parity, governance, and bundle test suite
.\.venv\Scripts\pytest.exe tests/python/ -q

# 4. Rebuild manifests & isolated WASM bundles when metadata/Rego changes
.\.venv\Scripts\python.exe scripts/export_tree_manifest.py --all
.\.venv\Scripts\python.exe scripts/build_wasm_bundle.py

# 5. Clean-room IP provenance linter
.\.venv\Scripts\python.exe -m open_gaap_rules.verifiers.ip_linter data/ examples/ metadata/ knowledge/
```
