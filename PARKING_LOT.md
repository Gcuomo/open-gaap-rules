# `open-gaap-rules` Deferred Runtime Capabilities (`PARKING_LOT.md`)

This document tracks post-schema runtime capabilities intentionally deferred while the core multi-topic schemas, Rego v1 rule engines, and zero-LLM proof verifiers are expanded. Every schema hook required by these capabilities has already been laid down without runtime or WASM bloat.

---

## 1. Pre-Decision Reverse Contagion Simulator (`simulate_contagion_impact()`)

- **Purpose:** Before executing a draft contract, credit memo, or off-corridor standalone sale, evaluate whether the marginal `+1` action breaches a corporate rolling-window cliff (turning a safe cohort into an implied price concession, losing observable SSP corridor coverage, or failing objective customer acceptance history). Replays open `ProofCertificate`s across the cohort to quantify portfolio-level revenue/margin shadow cost and surfaces `KnowledgeBaseLoader` structuring escape-hatch playbooks.
- **Schema Enablers Already In Place:**
  - `schemas/shared_context.schema.json` (`cohorts.customer_segment_id`, `cohorts.sku_id`, `cohorts.equity_plan_id`, `cohorts.investment_portfolio_id`).
  - Optional `proposed_action` delta leaves in `schemas/asc606_contract_core.schema.json` (`ASC606-L0257` `is_off_corridor_standalone_sale`, `ASC606-L0258` `grants_discretionary_concession`, `ASC606-L0259` `fails_or_waives_objective_acceptance`).
  - Escape-hatch safe-harbor leaves (`ASC606-L0079`, `ASC606-L0035`, `ASC606-L0147`, `ASC606-L0151`).
  - Declarative `contagion_spec` descriptors on `ASC606-G012`, `ASC606-G014`, and `ASC606-G021` in `metadata/asc606_node_index.json` (and passed through to `dist/asc606-bundle/tree_manifest.json`).

## 2. Append-Only `ProofStore` & Reverse Dependency Index

- **Purpose:** Local or enterprise append-only persistence indexing sealed `ProofCertificate` artifacts by `(entity_id, node_id, cohort_key, fact_fingerprint, reporting_period)` to support instant cohort lookups, audit trail retrieval, and portfolio replay.
- **Schema Enablers Already In Place:**
  - `schemas/proof_certificate.schema.json` (canonical SHA-256 provenance digests, `derivation_dag` keyed by immutable `ASC606-*` IDs, `completeness_ledger`, and `judgment_sensitivity`).

## 3. Forward Precedent Consistency (`ASC 250`)

- **Purpose:** Compute deterministic Layer 0/1 fact-fingerprint hashes across sealed proofs and emit `CONSISTENCY_DRIFT_ALERT` whenever a new Pass-2 judgment diverges from a prior concluded accounting policy/estimate without a distinguishing Layer 0 leaf.
- **Schema Enablers Already In Place:**
  - Canonical `input_facts_sha256`, `policy_sha256`, and `JUDGMENT_PREMISE` records inside `ProofCertificate`, plus immutable `ASC606-*` leaf IDs.

## 4. Retroactive Cut-Off Replay (`ASC 855` / `ASC 805`)

- **Purpose:** Patch recorded `FACT_AXIOM`s in prior-period sealed `ProofCertificate`s when Type I subsequent events (`ASC 855`) or business combination measurement-period adjustments (`ASC 805`) arrive, then deterministically replay OPA + `Decimal` math to quantify exact prior-period deltas.
- **Schema Enablers Already In Place:**
  - `verify_proof()` independent replay loop, `FACT_AXIOM` steps in `derivation_dag`, and Tier 1–2 `ASC 805` routing in `rego/usgaap/meta/precedence.rego`.

## 5. Typed Domain Event Bus (`schemas/domain_event.schema.json`)

- **Purpose:** Decoupled pub/sub event contract (`TAINT_EVENT`, `UNCONDITIONAL_RIGHT_REACHED`, `MAJOR_CONTRACT_LOSS`, `CUTOFF_REPLAY`) enabling federated cross-topic wake-ups (e.g., triggering `ASC 360`/`350` impairment tests, `ASC 810` VIE reconsideration, or `ASC 326` CECL transitions).
- **Schema Enablers Already In Place:**
  - `schemas/handoff_envelope.schema.json` (cycle-guarded inter-topic delegation), `schemas/balance_metadata.schema.json` (universal `ASC 830`/`740`/`810`/`260` output tags), and Tier 4 temporal lifecycle handoffs in `rego/usgaap/meta/precedence.rego`.
