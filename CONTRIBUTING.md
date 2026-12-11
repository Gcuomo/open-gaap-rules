# Contributing to `open-gaap-rules`

Thank you for contributing to `open-gaap-rules`. Every pull request must preserve the repository's **IP clean-room**, **three-valued Rego v1**, and **exact `Decimal` financial math** invariants.

## Non-Negotiable IP Clean-Room Rules

1. **Zero Copyrighted Prose:** Never paste, scrape, or paraphrase text from FASB ASC, IFRS Standards, or Big 4 accounting guides into any `.json`, `.rego`, `.py`, or `.md` file.
2. **Bare Coordinates Only (`METADATA_POINTER_ONLY`):** External standard citations in `data/asc_active_registry.json`, Rego handoffs, and exported manifests must store bibliographic coordinates and neutral status metadata only.
3. **Pure Operational Vocabulary for Layer 0:** Name new observable primitives using ERP, billing, credit, legal, and engineering terminology. Store all quantitative cutoff bands exclusively in `data/company_policy.json` (never hardcoded in GAAP `.rego` modules).
4. **100% Schema Annotation Coverage:** Every leaf property added under `facts` or `computed` in `schemas/asc606_*.schema.json` must declare both `x-epistemic-tier` and `x-discovery-source`.

## Mandatory Pre-PR Verification Checks

All four checks below must exit `0` with zero warnings or violations before opening a PR:

```powershell
# 1. Strict Rego v1 syntax & type check (Windows uses WSL OPA)
wsl opa check --strict rego/ tests/rego/

# 2. Full OPA unit test suite
wsl opa test data/ rego/ tests/rego/ -v

# 3. Python schema, calculator, verifier, checklist, and WASM bundle tests
.\.venv\Scripts\pytest.exe tests/python/ -v

# 4. IP clean-room provenance linter across data and conformance examples
.\.venv\Scripts\python.exe -m open_gaap_rules.verifiers.ip_linter data/ examples/
```

On Linux/macOS, invoke `opa` directly instead of `wsl opa`.
