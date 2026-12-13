# `open-gaap-rules`

An **Apache-2.0, IP-clean multi-topic neuro-symbolic rules engine** for U.S. GAAP (**Topic #1: `ASC 606` + `ASC 340-40`** and **Topic #2: `ASC 842` Leases**) built on **OPA Rego v1**, **JSON Schema Draft 2020-12**, and **Python `decimal.Decimal`**.

> **Clean-Room Design:** Encodes independently authored decision predicates, exact `Decimal` calculators, zero-LLM cryptographic `ProofCertificate`s, and bare ASC paragraph pointers (`METADATA_POINTER_ONLY`) — **zero** scraped or paraphrased FASB ASC or Big 4 prose. See [NOTICE](NOTICE) and [ARCHITECTURE.md](ARCHITECTURE.md).

## Multi-Topic Engine Footprint

| Topic Engine | Active Nodes | Active Leaves | Rego Gates | Advisory KB Cards | Gate `contagion_specs` | Isolated WASM Bundle |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Topic #1: `ASC 606` + `ASC 340-40`** | **320** | **259** | 29 (`ASC606-G001`..`G029`) | **5** (`ASC606-*`) | **3** (`G012`, `G014`, `G021`) | `dist/asc606-bundle/` |
| **Topic #2: `ASC 842` Leases (Lessee, Lessor & Overlays)** | **200** | **174** | 9 (`ASC842-G001`..`G009`) | **6** (`ASC842-*`) | **4** (`G002` ×2, `G003` ×2) | `dist/asc842-bundle/` |
| **Meta Precedence Router** | — | — | `usgaap.meta.precedence` | — | — | `dist/meta-router-bundle/` |
| **Total Public Engine** | **520** | **433** | **38** | **11** | **7** | **3 Isolated WASM Modules** |

## Bidirectional `ASC 842` ↔ `ASC 606` Federated Handoff Ports

Topics never import each other directly in Rego (`rego/usgaap/asc842/` has zero `import data.usgaap.asc606` statements, and vice versa). Cross-topic delegation flows strictly through cycle-guarded `HandoffEnvelope` records (`schemas/handoff_envelope.schema.json`), `rego/usgaap/meta/precedence.rego`, and `src/open_gaap_rules/federation/orchestrator.py`:

- **`ASC 842` → `ASC 606` (`allocate_lessor_components_ssp`):** Routes Lessor `842-10-15-38` bundled lease/nonlease consideration through `ASC 606` Step 4 SSP allocation before running `ASC 842` classification and `ASU 2021-05` Day-1 selling-loss overrides.
- **`ASC 842` → `ASC 606` (`evaluate_combined_nonlease_contract` / `META-H001`):** Routes `842-10-15-42A` / `15-42B` predominant nonlease combinations into a full `ASC 606` callee `ProofCertificate`.
- **`ASC 842` → `ASC 606` (`evaluate_sale_leaseback_control_transfer`):** Validates `842-40-25-1`..`25-3` control transfer (including real-estate repurchase-option blockers → `FAILED_SALE_FINANCING`) via `ASC 606` control rules.
- **`ASC 606` → `ASC 842` (`evaluate_embedded_lease_bifurcation`):** Bifurcates embedded leases surfaced at `ASC 606` Step 0 scope routing into the `ASC 842` engine.

## Why Neuro-Symbolic? The 259-Leaf ASC 606 Evidence Discovery Breakdown

Introspecting the canonical ASC 606 Layer 0 + Layer 1 schemas (`schemas/asc606_contract_core.schema.json` and `schemas/asc606_mod_primitives.schema.json`) shows that **over half of all required accounting primitives originate outside the contract text**:

| `x-discovery-source` | Annotated Leaves | Share | Examples |
| :--- | :---: | :---: | :--- |
| `CONTRACT_TEXT` | **115** | **44.4%** | Execution form, pricing mechanism, termination clauses, acceptance terms, discretionary concessions |
| `ERP_CATALOG_OR_BILLING` | **56** | **21.6%** | 12m/24m standalone SKU invoice counts, corridor coverage, off-corridor sales, credit memos, deposits |
| `ENGINEERING_OR_OPS_INQUIRY` | **49** | **18.9%** | Standalone code execution, open interfaces, custom BOM %, rework cost, infrastructure hosting, acceptance checks |
| `COMPUTED_PYTHON` | **24** | **9.3%** | `Decimal` SSP allocations, rework ratios, concession frequency, commission/option spreads |
| `CREDIT_OR_LEGAL_FILE` | **15** | **5.8%** | Credit grade, 90d past-due AR, insolvency indicators, legal title to WIP |
| **Total Annotated Leaves** | **259** | **100.0%** | **44.4% Contract Text vs. 55.6% Enterprise Telemetry & Deterministic Math** |

## Architecture Summary

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design specification and [PARKING_LOT.md](PARKING_LOT.md) for deferred runtime capabilities.

1. **Layer 0 & Layer 1 Schemas (`schemas/`):** Strictly observable contract, ERP, credit, and engineering primitives (`additionalProperties: false`, zero derived GAAP conclusion booleans) plus shared federation contracts (`shared_context`, `handoff_envelope`, `balance_metadata`, `proof_certificate`, `node_index`, `tree_manifest`, `knowledge_card`).
2. **Isolated Layer 2 OPA Rego v1 Engines (`rego/usgaap/`):**
   - `rego/usgaap/asc606/`: 5-step revenue pipeline, 4 overlays (`contract_modifications`, `principal_vs_agent`, `warranties_and_rights`, `asc340_40_costs`), and 15 Layer 0 telemetry predicates.
   - `rego/usgaap/asc842/`: Lessee & Lessor 5-step pipeline (`step0_scope_and_id`..`step4_measurement`, including `ASU 2023-01` & `ASU 2021-05`) and 4 overlays (`modifications`, `build_to_suit`, `sale_leaseback`, `subleases`).
   - `rego/usgaap/meta/precedence.rego`: Cross-topic precedence router.
3. **Exact `Decimal` Math & Zero-LLM Proofs (`src/open_gaap_rules/`):**
   - `calculators/asc606_math.py` & `calculators/asc842_math.py`: Exact `Decimal` (`ROUND_HALF_UP`) financial math with float rejection.
   - `proofs/` & `federation/`: Cryptographic `ProofCertificate` compilation, independent replay verification, and cycle-guarded multi-topic proof chaining.
   - `verifiers/` & `knowledge/`: IRAC+ v2 Gates `G-01`..`G-07`, clean-room `ip_linter`, `evidence_checklist`, and layered `KnowledgeBaseLoader` (11 public clean-room CPA Knowledge Cards).
4. **Web / Client Artifact Exporters (`scripts/`):**
   - `mint_node_ids.py --topic {asc606,asc842}`: Idempotently mints permanent topic-prefixed node IDs.
   - `export_tree_manifest.py --all`: Exports strictly isolated `dist/asc606-bundle/tree_manifest.json` and `dist/asc842-bundle/tree_manifest.json`.
   - `build_wasm_bundle.py`: Compiles `dist/asc606-bundle/`, `dist/asc842-bundle/`, and `dist/meta-router-bundle/` via `opa build -t wasm` with verified SHA-256 `bundle_meta.json` digests.

## Quickstart

```powershell
# Create virtual environment and install editable with dev tools
python -m venv .venv
.\.venv\Scripts\pip.exe install -e ".[dev]"

# Verify OPA Rego v1 rules & unit tests (Windows via WSL OPA; Linux/macOS use `opa`)
wsl opa check --strict rego/ tests/rego/
wsl opa test data/ rego/ tests/rego/ -v

# Export isolated decision-tree manifests & compile all 3 WASM bundles
.\.venv\Scripts\python.exe scripts/export_tree_manifest.py --all
.\.venv\Scripts\python.exe scripts/build_wasm_bundle.py

# Run Python test suite & IP clean-room linter
.\.venv\Scripts\pytest.exe tests/python/ -v
.\.venv\Scripts\python.exe -m open_gaap_rules.verifiers.ip_linter data/ examples/ metadata/ knowledge/ dist/asc606-bundle/tree_manifest.json dist/asc842-bundle/tree_manifest.json
```

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
