---
name: gaap-rules-engine
description: Enforces IP-clean U.S. GAAP rules-engine conventions, Draft 2020-12 schemas, OPA Rego v1 three-valued predicates, strict topic isolation, immutable node IDs, exact Python Decimal math, and deterministic verifiers when authoring or modifying schemas, Rego policies, calculators, metadata, knowledge cards, or conformance examples in open-gaap-rules. Do not use for unrelated coding tasks outside this repository.
---

# `open-gaap-rules` Engineering Skill

Consult `ARCHITECTURE.md`, `README.md`, `CONTRIBUTING.md`, and `PARKING_LOT.md` at the repository root before making structural changes. Note the naming distinction: the **repository directory and distribution name** is hyphenated (`open-gaap-rules`), while the **Python import package** is underscored (`open_gaap_rules`).

## 1. Repository Layout (Post-Split Public Engine)

- `schemas/` — JSON Schema Draft 2020-12 contracts (topic primitives, `shared_context`, `handoff_envelope`, `balance_metadata`, `proof_certificate`, `irac_plus_v2`, `knowledge_card`, `node_index`, `tree_manifest`).
- `rego/usgaap/<topic>/` — Isolated topic Rego v1 engines (e.g., `asc606/`, `asc842/`); `rego/usgaap/meta/` holds the cross-topic precedence router (`precedence.rego`).
- `data/` — Strictly OPA runtime inputs only (`asc_active_registry.json`, `company_policy.json`). Never place non-OPA metadata or pricing files here.
- `metadata/` — Immutable topic node indices (`asc606_node_index.json`, `asc842_node_index.json`) plus optional declarative `contagion_spec` descriptors.
- `knowledge/` — Clean-room `ORIGINAL_CPA_AUTHORED` advisory Knowledge Cards loaded by `open_gaap_rules.knowledge.loader.KnowledgeBaseLoader`.
- `src/open_gaap_rules/` — Python package (`calculators/`, `verifiers/`, `federation/`, `knowledge/`, `proofs/`, `opa_runner.py`, `paths.py`, `topology.py`).
- `examples/conformance/` — Public conformance examples across topics.
- `dist/` — Gitignored build outputs (exported manifests and per-topic WASM bundles).

## 2. Non-Negotiable IP Clean-Room Guardrails

1. **Zero Copyrighted Prose:** Never paste, scrape, reproduce, or paraphrase verbatim text from FASB ASC, IFRS Standards, or Big 4 accounting guides into any `.json`, `.rego`, `.py`, or `.md` file.
2. **Bare Pointers Only (`METADATA_POINTER_ONLY`):** Reference external standards strictly by bibliographic coordinates (e.g., `"ASC 606-10-25-12(b)"`, `"ASC 842-10-15-3"`) and neutral metadata tags (`authority_tier`, `rule_modality`, `practice_consensus`). `METADATA_POINTER_ONLY` records must never carry `verbatim_text`, `excerpt`, `distilled_summary`, `full_text`, `paraphrase`, or `summary_text`.
3. **Permitted Full Text:** Only public-domain U.S. federal government works (`PUBLIC_DOMAIN_US_GOV`) or independently authored original content (`ORIGINAL_CPA_AUTHORED`, such as `knowledge/` cards and synthetic conformance examples).
4. **Enforce `ip_provenance`:** Every normative JSON record must declare a valid `ip_provenance` enum and pass `python -m open_gaap_rules.verifiers.ip_linter` with zero violations.

## 3. Schema-First Discipline & Immutable Node IDs

1. **Draft 2020-12 & Observable Primitives Only:** Enforce `"additionalProperties": false` and explicit `required` arrays. Never add derived GAAP conclusion booleans (e.g., `is_distinct`, `is_principal`, `is_finance_lease`) inside `input.facts`; decompose into quote-verifiable ERP, billing, legal, credit, or engineering primitives grounded in sibling `evidence_map`.
2. **100% Annotation Coverage:** Every leaf under `facts` or `computed` in topic schemas must declare both `x-epistemic-tier` and `x-discovery-source` (using neutral operational vocabulary).
3. **Immutable Topic-Prefixed IDs:** Mint and sync permanent `ASC606-*` / `ASC842-*` IDs strictly via `scripts/mint_node_ids.py --topic <topic>`. Never mutate, renumber, or reuse an existing `x-node-id`; deprecate via `x-superseded-by` / `status: "DEPRECATED"` forwarding.
4. **Respect `PARKING_LOT.md`:** Keep deferred runtime capabilities (reverse contagion simulation, persistent `ProofStore`, forward consistency drift alerts, retroactive cutoff replay, domain event bus) out of core engine runtime unless explicitly prioritized; preserve their schema hooks cleanly without WASM bloat.

## 4. OPA Rego v1 & Strict Topic Isolation

1. **Strict Rego v1 Syntax:** Start every `.rego` file with `import rego.v1`, use explicit `if` on rule bodies, and `contains` on multi-value sets.
2. **Strict Topic Isolation:** Zero direct cross-topic Rego imports (e.g., `rego/usgaap/asc606/` must never import `data.usgaap.asc842.*` or vice versa). Route all cross-topic delegation through `HandoffEnvelope` (`schemas/handoff_envelope.schema.json`), `rego/usgaap/meta/precedence.rego`, and `open_gaap_rules.federation.handoff_guard`.
3. **Three-Valued Predicate Contract:** Predicate and step evaluators must export:
   - `raw_status` — deterministic value or `"AMBIGUOUS_NEEDS_JUDGMENT"`.
   - `ambiguity_reasons` — set (`contains`) of `{ "gate", "code", "pointers", "question" }` with bare ASC pointers.
   - `effective_status` — equals `raw_status` when unambiguous, or accepts `input.resolved_judgments.<gate>.verdict` **only when `slot.verified_gates_passed == true`** and `verdict` is in the valid enum set.
4. **Mutually Exclusive Partitions & Short-Circuiting:** Guard deterministic branches against conflicting assignments and gate `active_judgment_handoffs` sequentially so downstream ambiguities never fire when an upstream gate resolves or blocks the transaction.
5. **Policy Separation:** Read corporate elections, thresholds, and tolerance bands exclusively from `data.company_policy.*` — never hardcode company-specific percentages in GAAP `.rego` modules. Emit explicit `policy_violations` for prohibited treatments or GAAP-vs.-policy conflicts.

## 5. Exact `Decimal` Math, Verifiers, Proofs & Bundles

1. **Decimal-Only Math (`src/open_gaap_rules/calculators/`):** Initialize `decimal.Decimal` from strings or integers (never raw floats), apply explicit `ROUND_HALF_UP`, and assert exact penny tie-outs for allocations, present values, schedules, and catch-ups.
2. **Deterministic Verifiers (`src/open_gaap_rules/verifiers/`):** Enforce IRAC+ v2 Gates `G-01`..`G-07` (`irac_verifier.py`), clean-room provenance (`ip_linter.py`), and `x-discovery-source` intake checklists (`evidence_checklist.py`). Keep proof compilation and zero-LLM replay verification (`proofs/compiler.py`, `proofs/verifier.py`) strictly deterministic.
3. **Unit Tests & Artifacts:** Every new `.rego` module requires a matching `tests/rego/*_test.rego` covering deterministic paths, short-circuiting, ambiguity triggers, verified vs. unverified Pass-2 overrides, and policy traps. Build isolated per-topic + meta-router WASM bundles via `scripts/build_wasm_bundle.py` and decision-tree manifests via `scripts/export_tree_manifest.py`.

## 6. Standard Verification Commands

Run all applicable checks before completing changes (on Linux/macOS, invoke `opa` directly instead of `wsl opa`):

```powershell
# 1. Strict Rego v1 syntax and type check
wsl opa check --strict rego/ tests/rego/

# 2. OPA Rego unit test suite
wsl opa test data/ rego/ tests/rego/ -v

# 3. Python schema, calculator, verifier, federation, proof, and bundle tests
.\.venv\Scripts\pytest.exe tests/python/ -q

# 4. Decision-tree manifest & isolated WASM bundle builds
.\.venv\Scripts\python.exe scripts/export_tree_manifest.py
.\.venv\Scripts\python.exe scripts/build_wasm_bundle.py

# 5. Clean-room IP provenance linter
.\.venv\Scripts\python.exe -m open_gaap_rules.verifiers.ip_linter data/ examples/ metadata/ knowledge/
```
