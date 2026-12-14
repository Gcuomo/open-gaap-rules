# `open-gaap-rules` Architecture

`open-gaap-rules` is a public, Apache-2.0, **IP-clean multi-topic neuro-symbolic rules engine** for U.S. GAAP built on **JSON Schema Draft 2020-12**, **OPA Rego v1**, and **Python `decimal.Decimal`**.

---

## 1. Core Design Principles

1. **Separate Symbolic Logic, Exact Math, and Judgment:**
   - **OPA Rego v1 (`rego/usgaap/`)** executes deterministic accounting logic, scope routing, exception handling, policy-conflict detection, and three-valued ambiguity handoffs.
   - **Python `decimal.Decimal` (`src/open_gaap_rules/calculators/`)** performs all currency arithmetic, SSP allocations, present-value calculations, ratios, and modification adjustments with explicit `ROUND_HALF_UP` and zero binary floats.
   - **Pass-2 Judgment Slots (`resolved_judgments`)** are accepted by Rego **only** when deterministic verifiers (`Gates G-01..G-07`) set `verified_gates_passed == true`.
2. **Rules Engine, Not a Digital Textbook (100% Clean-Room IP):**
   - External copyrighted standards (FASB ASC, IFRS, Big 4 guides) are referenced strictly as bare bibliographic coordinates (`METADATA_POINTER_ONLY`), never as verbatim or paraphrased prose.
   - Independently authored schemas, Rego modules, calculators, conformance examples, node indices, and advisory Knowledge Cards carry `ip_provenance: "ORIGINAL_CPA_AUTHORED"`.
   - Public-domain U.S. federal works (SEC OCA speeches, SABs, Reg S-X) carry `ip_provenance: "PUBLIC_DOMAIN_US_GOV"`.
   - Enforced continuously via `python -m open_gaap_rules.verifiers.ip_linter`.
3. **Strict Separation of OPA Runtime Data vs. Metadata & Advisory Content:**
   - `data/` holds strictly OPA runtime inputs (`asc_active_registry.json`, `company_policy.json`).
   - `metadata/` holds immutable node indices (`asc606_node_index.json`, `asc842_node_index.json`) including gate-level `contagion_specs`.
   - `knowledge/` holds clean-room advisory CPA Knowledge Cards (`knowledge/general/` and optional industry/private overlays).
   - Zero non-OPA metadata or knowledge cards ever bleed into compiled `data.json` inside WASM bundles.

---

## 2. Multi-Topic Federation & Strict Topic Isolation

Every accounting standard lives in an isolated namespace with permanent, never-reused topic-prefixed node IDs (`ASC606-*`, `ASC842-*`) minted idempotently via `scripts/mint_node_ids.py --topic <topic>`.

```text
                        ┌────────────────────────────────────┐
                        │  schemas/shared_context.schema.json│
                        │ (entity, transaction, cohorts)     │
                        └─────────────────┬──────────────────┘
                                          │
                        ┌─────────────────▼──────────────────┐
                        │  rego/usgaap/meta/precedence.rego  │
                        │    (dist/meta-router-bundle/)      │
                        └──────┬─────────────────────┬───────┘
                               │  HandoffEnvelope    │
             ┌─────────────────▼──┐  (cycle-guarded) ┌▼─────────────────┐
             │  rego/usgaap/asc606│◄────────────────►│  rego/usgaap/    │
             │  298 nodes / 237 L │   federation/    │  asc842/         │
             │  dist/asc606-bundle│   orchestrator   │  180 nodes/154 L │
             └────────────────────┘                  │  dist/asc842-    │
                                                     │  bundle/         │
                                                     └──────────────────┘
```

### Isolation Invariants
- **Zero Cross-Topic Rego Imports:** `rego/usgaap/asc606/` never imports `data.usgaap.asc842.*`, and `rego/usgaap/asc842/` never imports `data.usgaap.asc606.*`.
- **Cycle-Guarded Handoffs:** Cross-topic calls use `schemas/handoff_envelope.schema.json`, validated by `src/open_gaap_rules/federation/handoff_guard.py` and orchestrated by `src/open_gaap_rules/federation/orchestrator.py`.
- **Universal Balance Tags:** Concluded outputs attach `schemas/balance_metadata.schema.json` tags for downstream cross-cutting standards (`ASC 830`, `ASC 740`, `ASC 810`, `ASC 260`).

### Live Bidirectional `ASC 842` ↔ `ASC 606` Ports
| Direction | Callee Port / Trigger | Accounting Purpose |
| :--- | :--- | :--- |
| `ASC 842` → `ASC 606` | `allocate_lessor_components_ssp` | Allocates bundled lessor consideration (`ASC 842-10-15-38`) using `ASC 606` Step 4 relative SSP math before `ASC 842` classification & `ASU 2021-05` override. |
| `ASC 842` → `ASC 606` | `evaluate_combined_nonlease_contract` (`META-H001`) | Routes `ASC 842-10-15-42A`/`15-42B` predominant nonlease combinations into a full `ASC 606` callee `ProofCertificate`. |
| `ASC 842` → `ASC 606` | `evaluate_sale_leaseback_control_transfer` | Evaluates `ASC 842-40-25-1`..`25-3` transfer of control (including real-estate repurchase-option blockers → `FAILED_SALE_FINANCING`). |
| `ASC 606` → `ASC 842` | `evaluate_embedded_lease_bifurcation` | Bifurcates embedded leases identified during `ASC 606` Step 0 scope screening into `ASC 842`. |

---

## 3. Immutable Node Indices, `contagion_specs`, and Knowledge Cards

### Immutable Node Indices (`metadata/*_node_index.json`)
- Validated against `schemas/node_index.schema.json`; every active schema leaf carries a matching `x-node-id`, `x-epistemic-tier`, and `x-discovery-source`.
- **Canonical Concept-Per-Leaf Invariant (`alias_paths` & Anti-Duplication Guard):**
  - Within a topic namespace, each distinct accounting primitive MUST have **exactly one** `ACTIVE` canonical leaf `node_id` anchored in its primary schema (`asc606_contract_core.schema.json` or `asc842_lease_core.schema.json`). Never define the same semantic fact at two paths inside the same core schema.
  - When a standalone overlay schema (`asc606_mod_primitives.schema.json` or `asc842_mod_primitives.schema.json`) re-exposes an existing primitive so callers can validate overlay payloads without bloating the core schema, the overlay property MUST reuse the canonical `x-node-id` (with identical `x-epistemic-tier` and `x-discovery-source`) rather than minting a duplicate `Lxxxx` ID.
  - `scripts/mint_node_ids.py` automatically aggregates secondary overlay bindings onto the canonical leaf's `alias_paths[]` array (`alias_schema_paths[]` in `tree_manifest.json`), preserves any previously minted duplicate IDs as `status: "DEPRECATED"` with `superseded_by` redirects (never deleting or reusing IDs), and **fails fast** if two `ACTIVE` leaves share a property name (outside the explicitly whitelisted generic array metadata keys `description` and `item_id`).
- **Active leaf `display_label`s** in `metadata/*_descriptions.json` must also remain unique within each topic (enforced by automated tests) so tree explorers never surface ambiguous or seemingly duplicated inputs.
- **Explicit Three-Valued `"NO"` & Required-vs-Optional Nullability Rule:**
  - Never encode tri-state clearance as `NOT(leaf == "YES")` in `metadata/*_gate_logic.json` (which silently treats `"UNCLEAR"` or missing values as passing). Always express clearance positively as `leaf == "NO"`.
  - For **required** schema leaves (non-nullable `$defs/triStateOrLegacyBool` in `required[]`), `IS_NULL` must **never** equate to `"NO"` in either JSON Schema, Rego, or `gate_logic` (enforced by `test_zero_not_eq_yes_and_no_is_null_on_required_leaves` and Rego unit tests). For **optional** overlay leaves, `ANY_OF([leaf == "NO", leaf IS_NULL])` is permitted so omitted non-applicable overlay flags evaluate equivalently to `"NO"`.
- **Gate-Level `contagion_specs`:** Portfolio-level cohort cliffs are declared solely on `GATE` nodes as a standardized `contagion_specs` array (each entry carries `authority_pointer`, `mechanism`, `cohort_key_path`, `action_delta_leaf_id`, optional trailing numerator/denominator leaf IDs, `policy_threshold_key`, `rolling_window_months`, and `escape_hatch_leaf_ids`):
  - **ASC 606 (3 cliffs):** `ASC606-G012` (`ASC 606-10-32-6`), `ASC606-G014` (`ASC 606-10-32-32`), `ASC606-G021` (`ASC 606-10-55-85`) — all `ROLLING_RATIO_CLIFF`.
  - **ASC 842 (4 asset-class cliffs on `shared_context.cohorts.asset_class_id`):**
    - `ASC842-G002`: Lessee component combination (`ASC 842-10-15-37`, `BINARY_PRECEDENT_CLIFF`) and Lessor component combination (`ASC 842-10-15-42A`, `BINARY_PRECEDENT_CLIFF`).
    - `ASC842-G003`: Non-PBE risk-free rate election (`ASC 842-20-30-3`, `BINARY_PRECEDENT_CLIFF`) and 36-month renewal practice drift (`ASC 842-10-30-1`, `ROLLING_RATIO_CLIFF`, `asc842.historical_renewal_exercise_alert_pct`).
- Runtime simulation of these cliffs remains intentionally deferred per [PARKING_LOT.md](PARKING_LOT.md).

### Layered Clean-Room Knowledge Base (`knowledge/`)
- `open_gaap_rules.knowledge.loader.KnowledgeBaseLoader` validates cards against `schemas/knowledge_card.schema.json`, merges general (`knowledge/general/`), industry (`knowledge/industries/`), and optional external overlay directories in deterministic precedence order, forwards `DEPRECATED -> superseded_by` node IDs across all topic indices, and renders compact `format_agent_hints()` prompt blocks.
- Public baseline ships **11 active `ORIGINAL_CPA_AUTHORED` cards** (5 `ASC606-*` + 6 `ASC842-*`).

---

## 4. Zero-LLM Proofs & Isolated Per-Topic WASM Bundles

1. **Zero-LLM Proof Certificates (`src/open_gaap_rules/proofs/`):**
   - `compile_proof()` and `compile_federated_proof()` emit canonical SHA-256 `ProofCertificate` artifacts (`schemas/proof_certificate.schema.json`) with complete derivation DAGs and zero unaccounted nodes.
   - `verify_proof()` and `verify_federated_proof()` independently replay OPA + `Decimal` math to detect any input, policy, or cross-graph handoff tampering.
2. **Three Strictly Isolated WASM Bundles (`dist/`, gitignored):**
   - `dist/asc606-bundle/`: `policy.wasm` (`data/` + `rego/usgaap/asc606/`), clean `data.json`, `tree_manifest.json` (`298` `ASC606-*` active nodes, `297` edges, `237` canonical leaves, `22` deprecated redirects, `5` KB cards, `0` `ASC842-*` IDs), and SHA-256 `bundle_meta.json`.
   - `dist/asc842-bundle/`: `policy.wasm` (`data/` + `rego/usgaap/asc842/`, entrypoints `usgaap/asc842/pipeline/decision` and `usgaap/asc842/pipeline/proof_trace`), clean `data.json`, `tree_manifest.json` (`180` `ASC842-*` active nodes, `179` edges, `154` canonical leaves, `20` deprecated redirects, `6` KB cards, `0` `ASC606-*` IDs), and SHA-256 `bundle_meta.json`.
   - `dist/meta-router-bundle/`: Lightweight `policy.wasm` (`rego/usgaap/meta/precedence.rego` only, empty `data.json`, and `bundle_meta.json`).

---

## 5. Community Proposal Contract (`ProposalBundle` v1.0.0) & Two-Stage Moderation CI

1. **Manifest Palette Enrichment (`scripts/export_tree_manifest.py`):**
   - Each topic manifest (`dist/<topic>-bundle/tree_manifest.json`) exports per-`LEAF` `value_schema` metadata, per-`GATE` `rego_module` paths, declarative `decision_logic` ASTs, pointer-blind `description` blocks, and a topic-scoped `palette_catalog` (`policy_keys`, `shared_context_paths`, `computed_metrics`, `handoff_ports`) so external explorer/authoring UIs remain strictly read-only consumers without touching `schemas/`, `rego/`, or `data/`.
2. **Strict Two-Tier Contract (`schemas/proposal_bundle.schema.json`):**
   - **`TIER_A_TEXT_PATCH`** (`tier_a_patches[]`): Strictly limited to pointer-blind node description edits (`EDIT_DESCRIPTION_FIELD`) and clean-room Knowledge Card edits/additions (`EDIT_KNOWLEDGE_CARD_FIELD`, `ADD_KNOWLEDGE_CARD`).
   - **`TIER_B_STRUCTURAL`** (`tier_b_changes`): Staged structural changes supporting ephemeral `DRAFT-(B|G|H|L)[0-9]{1,3}` IDs, `gate_logic_edits[]` (requiring `scenario_tests[]`), `contagion_spec_edits[]`, `lifecycle_edits[]`, and `escalation_requests[]`.
   - `tier_a_patches` and `tier_b_changes` are strictly mutually exclusive (`additionalProperties: false`).
3. **Two-Stage Validation & Moderation CI (`.github/workflows/proposal-moderation.yml`):**
   - **Stage 2 Validator (`src/open_gaap_rules/verifiers/proposal_validator.py`, CLI `scripts/validate_proposal_bundle.py`):** Enforces Draft 2020-12 schema conformance, base SHA/manifest freshness, clean-room IP lint & pointer-blind prose guards, strict topic isolation, ephemeral `DRAFT-*` graph/key integrity, type/comparator safety, tri-state `UNCLEAR` negation warnings, precedence reachability, mandatory `scenario_tests[]` execution through the `Decimal` AST evaluator (`gate_logic_parity.py`), 30,000-byte LLM FSM core schema projection ceiling, dry-run sequential ID minting, and deterministic AST-to-Rego v1 candidate previews (`gate_logic_compiler.py`).
   - **Maintainer-Gated Tier A Apply:** Adding `mod-approved-tier-a` on a validated `proposal:tier-a` issue runs `--apply-tier-a`, enforces strict file-scope limits (`metadata/*_descriptions.json` or `knowledge/general/*.json` only), re-exports manifests, runs `pytest` + `ip_linter`, and opens a clean PR. Tier B proposals always require human Rego/schema review and are never auto-applied.
