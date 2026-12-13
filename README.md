# `open-gaap-rules`

An **Apache-2.0, IP-clean neuro-symbolic rules engine** for U.S. GAAP (`ASC 606` + `ASC 340-40`) built on **OPA Rego v1**, **JSON Schema Draft 2020-12**, and **Python `decimal.Decimal`**.

> **Clean-Room Design:** Encodes independently authored decision predicates, deterministic calculations, and bare ASC paragraph pointers (`METADATA_POINTER_ONLY`) — **zero** scraped or paraphrased FASB ASC or Big 4 prose. See [NOTICE](NOTICE).

## Why Neuro-Symbolic? The 259-Leaf Evidence Discovery Breakdown

Real-world revenue recognition is not just reading a contract PDF. Introspecting the canonical Layer 0 + Layer 1 schemas (`schemas/asc606_contract_core.schema.json` and `schemas/asc606_mod_primitives.schema.json`) reveals that **over half of all required accounting primitives originate outside the contract text**:

| `x-discovery-source` | Annotated Leaves | Share | Examples |
| :--- | :---: | :---: | :--- |
| `CONTRACT_TEXT` | **115** | **44.4%** | Execution form, pricing mechanism, termination clauses, acceptance terms, discretionary concessions |
| `ERP_CATALOG_OR_BILLING` | **56** | **21.6%** | 12m/24m standalone SKU invoice counts, corridor coverage, off-corridor sales, credit memos, deposits |
| `ENGINEERING_OR_OPS_INQUIRY` | **49** | **18.9%** | Standalone code execution, open interfaces, custom BOM %, rework cost, infrastructure hosting, acceptance checks |
| `COMPUTED_PYTHON` | **24** | **9.3%** | `Decimal` SSP allocations, rework ratios, concession frequency, commission/option spreads |
| `CREDIT_OR_LEGAL_FILE` | **15** | **5.8%** | Credit grade, 90d past-due AR, insolvency indicators, legal title to WIP |
| **Total Annotated Leaves** | **259** | **100.0%** | **44.4% Contract Text vs. 55.6% Enterprise Telemetry & Deterministic Math** |

Of those 259 leaves, `70` are tagged `TIER_2_QUASI_SUBJECTIVE` and guarded by three-valued `"YES"` / `"NO"` / `"UNCLEAR"` Rego routing so uncertain facts pause cleanly for verified judgment rather than silently defaulting.

## Architecture

1. **Layer 0 & Layer 1 Schemas (`schemas/`):** Strictly observable contract, ERP, credit, and engineering primitives (`additionalProperties: false`, zero derived GAAP conclusion booleans).
2. **Layer 2 OPA Rego v1 Engine (`rego/usgaap/asc606/`):**
   - Five-step pipeline (`step0_scope`, `step1_contract`, `step2_obligations`, `step3_price`, `step4_allocation`, `step5_recognition`, master `pipeline.rego`).
   - High-judgment overlays (`contract_modifications`, `principal_vs_agent`, `warranties_and_rights`, `asc340_40_costs`).
   - 15 composable Layer 0 ERP/engineering telemetry rollup predicates (`predicates/`).
   - Sequential short-circuiting and verified Pass-2 override locks (`verified_gates_passed == true`).
3. **Exact `Decimal` Financial Math (`src/open_gaap_rules/calculators/asc606_math.py`):** Relative SSP pro-rata allocations with exact penny tie-outs (`ROUND_HALF_UP`), residual checks, subset discounts (`32-37`), modification catch-ups (`25-13`), and Layer 0 ratio spreads.
4. **Deterministic Verifiers (`src/open_gaap_rules/verifiers/`):**
   - `irac_verifier.py`: Gates `G-01`–`G-07` for structured IRAC+ v2 memos.
   - `ip_linter.py`: Enforces clean-room `ip_provenance` across JSON artifacts.
   - `evidence_checklist.py`: Generates CPA intake checklists grouped by `x-discovery-source`.
5. **Web / Client Artifact Exporters (`scripts/`):**
   - `export_tree_manifest.py`: Exports the canonical 256-leaf decision graph (`dist/asc606-bundle/tree_manifest.json`).
   - `build_wasm_bundle.py`: Compiles `policy.wasm` + `data.json` + SHA-256 `bundle_meta.json` via `opa build -t wasm`.

## Quickstart

```powershell
# Create virtual environment and install editable with dev tools
python -m venv .venv
.\.venv\Scripts\pip.exe install -e ".[dev]"

# Verify OPA Rego v1 rules & 81 unit tests (Windows via WSL OPA)
wsl opa check --strict rego/ tests/rego/
wsl opa test data/ rego/ tests/rego/ -v

# Run Python unit tests & IP clean-room linter
.\.venv\Scripts\pytest.exe tests/python/ -v
.\.venv\Scripts\python.exe -m open_gaap_rules.verifiers.ip_linter data/ examples/

# Export canonical tree manifest & OPA WebAssembly bundle to dist/asc606-bundle/
.\.venv\Scripts\python.exe scripts/export_tree_manifest.py
.\.venv\Scripts\python.exe scripts/build_wasm_bundle.py
```

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
