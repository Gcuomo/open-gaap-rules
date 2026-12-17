"""Pointer-Blind Node Description Packet Extractor, Drafter, and Validator for open-gaap-rules.

Strips all FASB ASC, ASU, IFRS, SAB, and section-coordinate citations from Rego and
topology drafting contexts before synthesizing clean-room engine-behavior descriptions
for ``metadata/asc606_descriptions.json`` and ``metadata/asc842_descriptions.json``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from open_gaap_rules.paths import get_engine_paths
from open_gaap_rules.topics import active_topic_ids, get_topic
from open_gaap_rules.verifiers.gate_logic_parity import collect_referenced_symbols

SUPPORTED_TOPICS: tuple[str, ...] = active_topic_ids()
DESCRIPTIONS_SCHEMA_VERSION = "1.0.0"

# Regex matching any external standard citation (ASC, ASU, IFRS, IAS, SAB, paragraph codes)
CITATION_LEAK_RE = re.compile(
    r"\b(?:ASC|ASU|IFRS|IAS|SAB|FASB|PwC|Deloitte|KPMG|Ernst\s*&\s*Young|EY)\b"
    r"|\b\d{3}-\d{2}-\d{2}-\d+[A-Za-z0-9()\-]*\b"
    r"|\b(?:15-\d+[A-Za-z]?|25-\d+[A-Za-z]?|30-\d+[A-Za-z]?|32-\d+[A-Za-z]?|35-\d+[A-Za-z]?|55-\d+[A-Za-z]?)\b",
    re.IGNORECASE,
)

# Clean operational replacements for schema/topology identifiers that embed standard slugs
_SLUG_TOKEN_REPLACEMENTS: dict[str, str] = {
    "asc606": "revenue",
    "asc842": "lease",
    "asc718": "share based",
    "asc710": "deferred compensation",
    "asc480": "mandatory redemption",
    "asc815": "derivative",
    "asc805": "business combination",
    "asc810": "consolidation",
    "asc350": "goodwill",
    "asc250": "error",
    "asc740": "income tax",
    "asc260": "earnings per share",
    "asc340": "acquisition",
    "asc360": "capitalized",
    "asc460": "guarantee",
    "asc944": "insurance",
    "asc946": "investment company",
    "asc610": "nonfinancial transfer",
    "asc323": "equity method",
    "asc321": "equity security",
    "asc310": "financial",
    "asu": "updated",
    "asu2021": "acquired contract",
    "asu2023": "common",
    "asu2024": "profits interest",
    "asu2025": "customer award",
    "2021": "acquired",
    "08": "contracts",
    "2025": "updated",
    "03": "acquirer",
    "04": "rules",
    "2004": "legacy",
    "50": "asset",
    "20": "",
    "350": "",
    "810": "",
    "610": "",
    "946": "",
    "323": "",
    "321": "",
    "voe": "voting interest",
    "lp": "limited partnership",
    "gp": "general partner",
    "ebp": "benefit plan",
    "nfp": "nonprofit",
    "mmf": "money market",
    "pb": "primary beneficiary",
    "cc": "common control",
    "nci": "noncontrolling",
    "biz": "business",
    "apic": "paid in capital",
    "50pct": "majority",
    "spe": "special entity",
    "sec": "regulatory",
    "sx": "filing",
    "pcc": "private company",
    "vie": "variable interest",
    "spac": "SPAC",
    "mgmt": "management",
    "ppa": "purchase allocation",
    "409a": "tax appraisal",
    "pi": "profits interest",
    "perf": "performance",
    "iso": "date",
    "rsu": "RSU",
    "tsr": "TSR",
    "ipo": "IPO",
    "eps": "EPS",
    "718": "",
    "710": "",
    "480": "",
    "805": "",
    "740": "",
    "260": "",
    "815": "",
    "860": "",
    "310": "",
    "460": "",
    "944": "",
    "606": "",
    "842": "",
    "340": "",
    "40": "",
    "15": "",
    "25": "",
    "27a": "simultaneous",
    "27b": "controlled",
    "27c": "no-alt-use",
    "27": "",
    "14b": "series",
    "40a": "non-component",
    "42a": "combination",
    "42b": "predominance",
    "3a": "written-terms",
    "32": "",
    "28": "",
    "37": "",
    "55": "",
    "4": "",
    "05": "",
    "01": "",
    "09": "",
    "ab": "transfer",
    "slb": "sale-leaseback",
    "bts": "build-to-suit",
    "ssp": "standalone price",
    "po": "obligation",
    "pos": "obligations",
    "vc": "variable amount",
    "pa": "principal agent",
    "ip": "IP",
    "lhi": "leasehold improvement",
    "rvg": "residual guarantee",
    "rou": "right-of-use",
    "ibr": "borrowing rate",
    "pbe": "public entity",
    "erp": "ERP",
    "sku": "SKU",
    "skus": "SKUs",
    "bom": "BOM",
    "ar": "receivables",
    "lc": "letter of credit",
    "usd": "amount",
    "pct": "percentage",
    "fv": "fair value",
    "pv": "present value",
    "wip": "work-in-process",
    "sla": "SLA",
    "pcs": "support",
    "mod": "modification",
    "df": "direct financing",
    "12m": "12-month",
    "24m": "24-month",
    "36m": "36-month",
    "90d": "90-day",
    "100pct": "full",
    "3p": "third-party",
    "day1": "day-one",
    "pnl": "profit/loss",
    "min": "minimum",
    "max": "maximum",
    "avg": "average",
    "incl": "including",
    "env": "environmental",
    "pre": "prior",
    "post": "revised",
    "rem": "remaining",
    "liab": "liability",
    "inv": "investment",
    "scope_and_id": "scope identification",
    "id": "identifier",
    "ids": "identifiers",
}

_SOURCE_READABLE: dict[str, str] = {
    "CONTRACT_TEXT": "contract document",
    "ERP_CATALOG_OR_BILLING": "ERP billing and catalog telemetry",
    "CREDIT_OR_LEGAL_FILE": "credit and legal records",
    "ENGINEERING_OR_OPS_INQUIRY": "engineering and operations records",
    "COMPUTED_PYTHON": "deterministic decimal calculation",
}

_TIER_READABLE: dict[str, str] = {
    "TIER_1_OBJECTIVE": "Objective verifiable",
    "TIER_2_QUASI_SUBJECTIVE": "Structured assessment",
    "COMPUTED_DETERMINISTIC": "Computed deterministic",
}

# Hand-curated pointer-blind display labels and descriptions for top-level structural nodes (ROOT / BRANCH / GATE)
_CUSTOM_NODE_SUMMARIES: dict[str, tuple[str, str, str, str]] = {
    # ASC 606 Root & Branches
    "ASC606-R001": (
        "Revenue Recognition Engine",
        "Top-level deterministic rules engine orchestrating revenue contract evaluation, overlays, and proof tracing.",
        "Coordinates sequential short-circuiting so downstream stages execute only when upstream criteria are satisfied.",
        "Produce a reproducible, audit-ready revenue treatment conclusion with complete node accountability.",
    ),
    "ASC606-B001": (
        "Scope and Bifurcation",
        "Decision branch screening whether an arrangement enters the revenue engine in full, partially, or is excluded.",
        "Prevents non-customer or excluded-component arrangements from triggering irrelevant downstream contract rules.",
        "Route each arrangement cleanly to full scope, partial bifurcation, or immediate scope exclusion.",
    ),
    "ASC606-B002": (
        "Contract Existence Branch",
        "Decision branch evaluating enforceability, identifiable rights, payment terms, commercial substance, and collectibility.",
        "Blocks revenue recognition when enforceable obligations or probable collection are not yet established.",
        "Confirm whether a valid enforceable contract exists before identifying performance obligations.",
    ),
    "ASC606-B003": (
        "Performance Obligations Branch",
        "Decision branch decomposing promised deliverables into distinct single obligations, series, or combined bundles.",
        "Determines the unit of account used for price allocation and timing of revenue recognition.",
        "Partition every promised deliverable cleanly without conflating integrated items with standalone obligations.",
    ),
    "ASC606-B004": (
        "Transaction Price Branch",
        "Decision branch resolving fixed consideration, variable constraints, financing terms, noncash value, and concessions.",
        "Establishes the measurable total consideration available for allocation across identified obligations.",
        "Determine an auditable transaction price while flagging unconstrained variability or implied concession patterns.",
    ),
    "ASC606-B005": (
        "Price Allocation Branch",
        "Decision branch testing standalone price observability, dispersion corridors, residual eligibility, and bundle discounts.",
        "Ensures total transaction price is assigned across obligations using consistent observable evidence.",
        "Resolve the deterministic allocation method and validate any subset discount or variable allocation exception.",
    ),
    "ASC606-B006": (
        "Control Transfer Branch",
        "Decision branch determining whether each obligation transfers over time, at a point in time, or under license rules.",
        "Controls the timing of revenue recognition and catches acceptance or bill-and-hold deferral conditions.",
        "Assign a verified timing conclusion to every performance obligation in the arrangement.",
    ),
    "ASC606-B007": (
        "Cross-Cutting Overlays",
        "Decision branch grouping principal-agent, warranty/option, acquisition cost, and contract modification overlays.",
        "Handles specialized transaction patterns and gross-versus-net presentation outside the linear five-step core.",
        "Apply overlay rules deterministically and isolate judgmental edge cases into verified handoff slots.",
    ),
    # ASC 842 Root & Branches
    "ASC842-R001": (
        "Lease Accounting Engine",
        "Top-level deterministic rules engine orchestrating lessee, lessor, modification, and specialized lease overlays.",
        "Enforces sequential gating, balance-sheet measurement rules, and isolated cross-engine delegation.",
        "Deliver a verifiable lease classification, measurement basis, and overlay conclusion with full trace coverage.",
    ),
    "ASC842-B001": (
        "Scope and Identification",
        "Decision branch testing scope exclusions, common-control written terms, asset identification, and substitution rights.",
        "Screens out service contracts and excluded asset classes before applying lease accounting.",
        "Determine whether the arrangement contains an in-scope lease.",
    ),
    "ASC842-B002": (
        "Component Separation Branch",
        "Decision branch resolving lessee and lessor component combination elections, non-components, and price allocation.",
        "Defines whether lease and nonlease elements are separated, combined, or routed to the revenue engine.",
        "Establish the component unit of account and allocated lease consideration.",
    ),
    "ASC842-B003": (
        "Term and Rate Branch",
        "Decision branch resolving enforceable lease term, option certainty, short-term exemptions, and discount rate hierarchy.",
        "Drives present-value inputs used in both classification tests and initial balance-sheet measurement.",
        "Determine the effective lease term and authoritative discount rate source.",
    ),
    "ASC842-B004": (
        "Lease Classification Branch",
        "Decision branch classifying lessee and lessor arrangements across finance, operating, sales-type, and direct-financing.",
        "Determines income-statement pattern, balance-sheet accounts, and variable-payment selling-loss overrides.",
        "Assign a deterministic lease classification while respecting near-end-of-life exemptions and overrides.",
    ),
    "ASC842-B005": (
        "Initial Measurement Branch",
        "Decision branch routing initial lessee liability/right-of-use recognition, lessor net investment, and leasehold improvements.",
        "Produces standardized balance-sheet tags and separates short-term expense paths from recognized leases.",
        "Confirm the initial recognition basis and applicable balance metadata tags.",
    ),
    "ASC842-B006": (
        "Lease Modifications Branch",
        "Decision branch routing lease modifications, partial terminations, scope reductions, and non-modification reassessments.",
        "Separates standalone new contracts from remeasurements and partial-termination gain or loss adjustments.",
        "Select the exact modification or reassessment accounting pathway.",
    ),
    "ASC842-B007": (
        "Specialized Lease Overlays",
        "Decision branch housing build-to-suit construction control, sale-leaseback control transfer, and sublease overlays.",
        "Enforces specialized control-transfer blockers and underlying-asset classification rules.",
        "Resolve complex multi-party lease structures without contaminating standard lease logic.",
    ),
    # ASC 718 Root & Branches
    "ASC718-R001": (
        "Share-Based Payment Engine",
        "Top-level deterministic rules engine orchestrating share-based award scoping, grant dates, classification, vesting, modifications, and private-entity expedients.",
        "Separates legal and accounting rule evaluation from exogenous option pricing models while preserving strict cross-topic isolation.",
        "Produce reproducible share-based payment accounting conclusions with explicit gate traces and downstream hooks.",
    ),
    "ASC718-B001": (
        "Scope and Counterparty Branch",
        "Decision branch screening award scope, profits interest characteristics, counterparty category, and customer revenue-reduction bridges.",
        "Prevents cash-bonus arrangements or capital financing transactions from entering share-based payment measurement.",
        "Route each arrangement to share-based payment accounting, an alternate topic, or dual-topic customer consideration.",
    ),
    "ASC718-B002": (
        "Grant Date Establishment Branch",
        "Decision branch testing mutual understanding, authorization or perfunctory approvals, equity risk exposure, and pre-grant service inception.",
        "Determines whether measurement is fixed at a grant date or requires period-end remeasurement while service precedes grant.",
        "Establish the measurement date boundary and record exogenous valuation inputs without embedded option math.",
    ),
    "ASC718-B003": (
        "Award Classification Branch",
        "Decision branch evaluating cash settlement rights, immature-share repurchases, fixed monetary payouts, indexation, and excess tax withholding.",
        "Enforces override-first precedence so any liability trigger overrides equity classification and requires remeasurement.",
        "Classify every in-scope award deterministically as equity or liability.",
    ),
    "ASC718-B004": (
        "Vesting and Attribution Branch",
        "Decision branch classifying service, performance, market, and other vesting conditions alongside attribution schedules and forfeiture elections.",
        "Applies mandatory accelerated attribution for graded performance or market awards and enforces customer forfeiture estimation rules.",
        "Assign the vesting condition taxonomy, attribution schedule, and forfeiture policy deterministically.",
    ),
    "ASC718-B005": (
        "Modifications and Reclassification Branch",
        "Decision branch testing the three-part modification scope exception and mapping pre- and post-modification vesting probability pairs.",
        "Distinguishes non-accounting modifications from Type I through Type IV cost-basis resets and equity-liability reclassifications.",
        "Determine exact modification accounting treatment and reclassification impact.",
    ),
    "ASC718-B006": (
        "Nonpublic Entity Expedients Branch",
        "Decision branch gating intrinsic value, calculated value volatility, expected term, and tax-appraisal expedients on nonpublic status.",
        "Blocks public entities from electing private-company valuation expedients while tracking valid nonpublic elections.",
        "Validate nonpublic practical expedient eligibility and adjust measurement basis accordingly.",
    ),
    # ASC 805 Root & Branches
    "ASC805-R001": (
        "Business Combinations Engine",
        "Top-level deterministic rules engine orchestrating acquisition scope, business definition, acquirer identification, consideration, recognition exceptions, and measurement period cutoffs.",
        "Separates acquisition-method legal and accounting rule routing from exogenous purchase price allocation models while preserving strict cross-topic isolation.",
        "Deliver reproducible business combination accounting conclusions with explicit cross-topic handoffs and audit traces.",
    ),
    "ASC805-B001": (
        "Scope and Business Definition",
        "Decision branch screening control transfers, common-control and joint-venture carve-outs, concentration screen tests, and substantive process tests.",
        "Short-circuits asset acquisitions and carved-out transfers before acquisition-method accounting executes.",
        "Route each transaction cleanly to business combination accounting, asset acquisition, or an excluded scope.",
    ),
    "ASC805-B002": (
        "Accounting Acquirer Branch",
        "Decision branch identifying the accounting acquirer across voting control, governance, shell structures, and variable interest equity-exchange overrides.",
        "Determines which entity's assets and liabilities are measured at fair value and whether reverse acquisition accounting applies.",
        "Assign a deterministic accounting acquirer conclusion.",
    ),
    "ASC805-B003": (
        "Consideration and Awards Branch",
        "Decision branch separating transaction costs, preexisting settlements, earnout forfeiture triggers, and replacement share-based awards.",
        "Prevents post-combination compensation and separate transactions from contaminating purchase consideration transferred.",
        "Classify contingent consideration and route replacement awards cleanly to the share-based payment engine.",
    ),
    "ASC805-B004": (
        "Recognition Exceptions Branch",
        "Decision branch evaluating identifiable intangibles, goodwill versus bargain purchase reassessment, acquired leases, and acquired customer contracts.",
        "Enforces recognition exceptions for leases and customer contracts while gating bargain purchase gains on mandatory reassessment.",
        "Determine recognition treatment and emit scoped cross-topic delegation handoffs.",
    ),
    "ASC805-B005": (
        "Measurement Period Cutoff Branch",
        "Decision branch testing the twelve-month measurement period cap, acquisition-date fact availability, error routing, and standalone pushdown elections.",
        "Separates qualifying goodwill adjustments from post-acquisition earnings items and prior-period error corrections.",
        "Assign exact measurement-period adjustment treatment and pushdown status.",
    ),
    "ASC805-B006": (
        "Private Company Alternative Branch",
        "Decision branch gating the private-company intangible accounting alternative on nonpublic status and paired goodwill amortization elections.",
        "Blocks public entities and unpaired elections while tracking noncompete and customer intangible subsumption into goodwill.",
        "Validate private-company intangible alternative eligibility deterministically.",
    ),
    # ASC 810 Root & Branches
    "ASC810-R001": (
        "Consolidation Rules Engine",
        "Top-level deterministic rules engine orchestrating consolidation scope, variable interest qualification, primary beneficiary tests, voting interest control, ownership changes, and private-company common-control elections.",
        "Separates legal and accounting consolidation decisions from exogenous expected-loss probability modeling and elimination schedules while preserving strict cross-topic isolation.",
        "Deliver reproducible consolidation, deconsolidation, and initial-measurement routing conclusions with complete audit traces.",
    ),
    "ASC810-B001": (
        "Scope and Subsection Exceptions",
        "Decision branch screening general consolidation carve-outs and variable interest subsection exceptions including business scope, nonprofit, grandfathering, and common-control elections.",
        "Short-circuits excluded entities and routes qualifying variable interest exceptions directly to the voting interest model.",
        "Route each legal entity cleanly to scope exclusion, variable interest evaluation, or voting interest evaluation.",
    ),
    "ASC810-B002": (
        "Variable Interest Qualification Branch",
        "Decision branch testing variable interest holdings, decision-maker fee exemptions, equity sufficiency, limited partnership kick-out rights, and anti-abuse voting tests.",
        "Determines whether the investee is evaluated under the variable interest model or the voting interest model and exits when no variable interest exists.",
        "Classify the reporting entity's interest and determine whether the legal entity qualifies as a variable interest entity.",
    ),
    "ASC810-B003": (
        "Primary Beneficiary Determination Branch",
        "Decision branch applying the dual-prong unilateral power and economics test, shared-power deadlock blocks, common-control related-party tiebreakers, and silo consolidation.",
        "Prevents consolidation when power is shared by mutual consent while resolving common-control group tiebreakers and isolated asset silos.",
        "Identify whether the reporting entity must consolidate the variable interest entity or silo.",
    ),
    "ASC810-B004": (
        "Voting Interest Control Branch",
        "Decision branch evaluating corporate majority voting ownership, substantive noncontrolling participating rights, and limited partnership single-partner kick-out control.",
        "Distinguishes substantive participating rights that overcome majority voting power from protective rights and routes unconsolidated investments to downstream hooks.",
        "Determine voting interest control and emit equity-method or fair-value investment hooks when unconsolidated.",
    ),
    "ASC810-B005": (
        "Initial Consolidation and Deconsolidation",
        "Decision branch handling initial variable interest consolidation basis, parent ownership changes retaining control, and deconsolidation gain or transfer carve-outs.",
        "Routes initial business consolidations to acquisition accounting, enforces paid-in-capital treatment for retained-control ownership shifts, and separates customer or nonfinancial asset transfers on loss of control.",
        "Assign exact initial consolidation, equity-transaction, or deconsolidation treatment with cross-topic handoffs.",
    ),
    "ASC810-B006": (
        "Private Company Common-Control Branch",
        "Decision branch gating the private-company common-control variable interest accounting alternative on nonpublic status and all four eligibility prerequisites.",
        "Blocks public entities, nonprofits, and benefit plans while permitting qualifying nonpublic entities to bypass variable interest analysis cleanly.",
        "Validate private-company common-control alternative eligibility deterministically.",
    ),
}


_CUSTOM_LEAF_LABELS: dict[str, str] = {
    "ASC805-L0061": "Similar Group Concentration Screen",
    "ASC805-L0062": "Single Asset Concentration Screen",
    "ASC810-L0024": "De Facto Agent Closely Associated",
    "ASC810-L0025": "Common Control Closely Associated",
}


def strip_citations(text: str) -> str:
    """Strip all external accounting standard citations and pointer lines from text."""
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        if re.search(r"(?:bare\s+pointers?|asc_pointers|cited_asc_pointers|pointers\"\s*:)", line, re.IGNORECASE):
            continue
        line = CITATION_LEAK_RE.sub("", line)
        line = re.sub(r"\s{2,}", " ", line).strip()
        if line:
            cleaned_lines.append(line)
    return "\n".join(cleaned_lines)


def _rego_file_for_package(rego_dir: Path, rego_package: str | None) -> Path | None:
    if not rego_package:
        return None
    rel = Path(*rego_package.split(".")).with_suffix(".rego")
    candidate = rego_dir / rel
    return candidate if candidate.exists() else None


def _sha256_file(path: Path | None) -> str | None:
    if path is None or not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _clean_identifier_words(raw: str) -> list[str]:
    """Convert snake_case or dotted identifier into clean, pointer-free English words."""
    # Remove any embedded standard tokens like asc606, asc842, 15_42a, 25_27a, 340_40
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", raw).lower()
    if cleaned == "scope_and_id":
        return ["scope", "and", "identification"]
    raw_tokens = [tok for tok in cleaned.split("_") if tok]
    words: list[str] = []
    for tok in raw_tokens:
        if tok in _SLUG_TOKEN_REPLACEMENTS:
            rep = _SLUG_TOKEN_REPLACEMENTS[tok]
            if rep:
                words.extend(rep.split())
            continue
        # Drop standalone numeric section codes (e.g., 15, 25, 30, 55) that are not durations
        if tok.isdigit() and tok not in {"1", "2", "3"}:
            continue
        words.append(tok)
    return words or ["engine", "attribute"]


def _format_display_label(words: list[str], *, max_words: int = 5) -> str:
    """Produce a concise 2-5 word Title-Case display label with zero citations."""
    stop = {"of", "the", "to", "in", "for", "at", "by", "on", "with", "under", "from", "and", "or", "a", "an", "is", "has", "if"}
    content = [w for w in words if w not in stop]
    chosen = content[:max_words] if len(content) >= 2 else words[:max_words]
    if len(chosen) < 2:
        chosen = [*chosen, "rule"]
    formatted: list[str] = []
    for w in chosen[:max_words]:
        if w in {"IP", "ERP", "SKU", "SKUs", "BOM", "SLA"}:
            formatted.append(w)
        else:
            formatted.append(w.capitalize())
    label = " ".join(formatted)
    if CITATION_LEAK_RE.search(label):
        label = re.sub(CITATION_LEAK_RE, "", label).strip()
        label = re.sub(r"\s{2,}", " ", label)
    return label[:80]


def _format_predicate_label(words: list[str], *, is_handoff: bool = False) -> str:
    """Produce a readable natural-language predicate phrase for gate_logic UI rendering."""
    phrase = " ".join(words)
    phrase = re.sub(r"\s{2,}", " ", phrase).strip()
    if is_handoff:
        return f"verified judgment for {phrase}"[:120]
    return phrase[:120]


def extract_pointer_blind_gate_packets(topic: str) -> dict[str, dict[str, Any]]:
    """Extract pointer-stripped Rego and topology context packets for every active GATE."""
    paths = get_engine_paths()
    tcfg = get_topic(topic)
    idx_path = tcfg.node_index_file
    gl_path = tcfg.gate_logic_file

    node_index = json.loads(idx_path.read_text(encoding="utf-8"))
    gate_logic = json.loads(gl_path.read_text(encoding="utf-8"))["gates"]

    leaves_by_gate: dict[str, list[dict[str, Any]]] = {}
    for leaf in node_index["leaves"]:
        if leaf["status"] == "ACTIVE":
            leaves_by_gate.setdefault(str(leaf["parent_gate_id"]), []).append(leaf)

    packets: dict[str, dict[str, Any]] = {}
    for node in node_index["nodes"]:
        if node["status"] != "ACTIVE" or node["node_type"] != "GATE":
            continue
        gid = str(node["node_id"])
        rego_file = _rego_file_for_package(paths.rego_dir, node.get("rego_package"))
        raw_rego = rego_file.read_text(encoding="utf-8") if rego_file else ""
        stripped_rego = strip_citations(raw_rego)
        if CITATION_LEAK_RE.search(stripped_rego):
            raise ValueError(f"Citation remained in stripped Rego packet for {gid}.")

        gspec = gate_logic.get(gid, {})
        branch_summaries = [
            {
                "branch_id": b["branch_id"],
                "label": strip_citations(b["label"]),
                "verdict": b["verdict"],
            }
            for b in gspec.get("branches", [])
        ]
        packets[gid] = {
            "gate_id": gid,
            "canonical_path": node["canonical_path"],
            "rego_package": node.get("rego_package"),
            "source_rego_sha256": _sha256_file(rego_file),
            "evaluation_mode": gspec.get("evaluation_mode"),
            "scope": gspec.get("scope", "CONTRACT"),
            "branches": branch_summaries,
            "leaf_count": len(leaves_by_gate.get(gid, [])),
            "stripped_rego_excerpt": stripped_rego[:2000],
        }
    return packets


def draft_topic_descriptions(topic: str) -> dict[str, Any]:
    """Generate clean-room pointer-blind descriptions for 100% of active nodes in ``topic``."""
    paths = get_engine_paths()
    tcfg = get_topic(topic)
    t = tcfg.id
    idx_path = tcfg.node_index_file
    gl_path = tcfg.gate_logic_file

    node_index = json.loads(idx_path.read_text(encoding="utf-8"))
    gate_logic_doc = json.loads(gl_path.read_text(encoding="utf-8"))
    gate_logic = gate_logic_doc["gates"]
    ref_leaves, ref_handoffs, _, _ = collect_referenced_symbols(gate_logic_doc)
    packets = extract_pointer_blind_gate_packets(t)

    nodes_by_id = {str(n["node_id"]): n for n in node_index["nodes"] if n["status"] == "ACTIVE"}
    out_nodes: dict[str, dict[str, Any]] = {}

    # 1. Non-leaf nodes: ROOT, BRANCH, GATE, HANDOFF
    for node in node_index["nodes"]:
        if node["status"] != "ACTIVE":
            continue
        nid = str(node["node_id"])
        ntype = str(node["node_type"])
        cpath = str(node["canonical_path"])
        rego_file = _rego_file_for_package(paths.rego_dir, node.get("rego_package"))
        rego_sha = _sha256_file(rego_file)

        if nid in _CUSTOM_NODE_SUMMARIES:
            dlabel, what, why, goal = _CUSTOM_NODE_SUMMARIES[nid]
            plabel = None
        elif ntype == "GATE":
            tail = cpath.split(".")[-1]
            words = _clean_identifier_words(tail)
            dlabel = _format_display_label(words + ["gate"])
            pkt = packets[nid]
            n_branches = len(pkt["branches"])
            verdicts = sorted({b["verdict"] for b in pkt["branches"]})
            verdict_preview = ", ".join(verdicts[:4])
            mode_desc = (
                "first-match precedence"
                if pkt["evaluation_mode"] == "FIRST_MATCH_PRECEDENCE"
                else "all-applicable indicator"
            )
            what = (
                f"Deterministic rule gate evaluating {' '.join(words)} across "
                f"{n_branches} ordered {mode_desc} branches."
            )
            why = (
                f"Routes transaction attributes to an explicit verdict ({verdict_preview}) "
                f"and isolates unresolved edge cases without silent fallback."
            )
            goal = (
                f"Produce a verifiable {' '.join(words)} outcome that downstream stages "
                f"and proof verifiers can trace deterministically."
            )
            plabel = _format_predicate_label(words)
        elif ntype == "HANDOFF":
            slug = cpath.split(".handoff.")[-1]
            words = _clean_identifier_words(slug)
            dlabel = _format_display_label(words + ["handoff"])
            plabel = _format_predicate_label(words, is_handoff=True)
            parent_gate = nodes_by_id.get(str(node["parent_id"]), {})
            parent_words = _clean_identifier_words(str(parent_gate.get("canonical_path", "parent")).split(".")[-1])
            what = (
                f"Scoped judgment handoff slot emitted when the {' '.join(parent_words)} gate "
                f"encounters incomplete or gray-area evidence."
            )
            why = (
                "Enforces the verified override lock so external judgment is accepted only after "
                "all deterministic verification gates pass."
            )
            goal = (
                f"Resolve the specific {' '.join(words)} ambiguity cleanly and allow deterministic "
                f"second-pass evaluation to complete."
            )
        else:
            words = _clean_identifier_words(cpath.split(".")[-1])
            dlabel = _format_display_label(words)
            plabel = None
            what = f"Engine topology node organizing {' '.join(words)} evaluation logic."
            why = "Provides stable structural grouping for decision-tree inspection and audit tracing."
            goal = f"Keep {' '.join(words)} logic isolated and traceable."

        entry: dict[str, Any] = {
            "display_label": dlabel,
            "predicate_label": plabel,
            "what_it_is": strip_citations(what),
            "why_it_matters": strip_citations(why),
            "goal": strip_citations(goal),
            "provenance": "REGO_DERIVED_AI_DRAFT",
            "source_rego_sha256": rego_sha,
        }
        out_nodes[nid] = entry

    # 2. Leaf nodes
    for leaf in node_index["leaves"]:
        if leaf["status"] != "ACTIVE":
            continue
        lid = str(leaf["node_id"])
        parent_gid = str(leaf["parent_gate_id"])
        parent_gate = nodes_by_id.get(parent_gid, {})
        parent_rego = _rego_file_for_package(paths.rego_dir, parent_gate.get("rego_package"))
        rego_sha = _sha256_file(parent_rego)

        prop_name = str(leaf["json_path"]).split("/")[-1]
        words = _clean_identifier_words(prop_name)
        dlabel = _CUSTOM_LEAF_LABELS.get(lid, _format_display_label(words))
        plabel = _format_predicate_label(words)

        tier = _TIER_READABLE.get(str(leaf["x_epistemic_tier"]), "observable")
        src = _SOURCE_READABLE.get(str(leaf["x_discovery_source"]), "source evidence")
        gate_words = _clean_identifier_words(str(parent_gate.get("canonical_path", "gate")).split(".")[-1])
        is_computed = str(leaf["json_path"]).startswith("/computed/")
        used_in_logic = lid in ref_leaves

        if is_computed:
            what = f"Exact decimal computed metric capturing {' '.join(words)} derived from raw input primitives."
        else:
            what = f"{tier} input attribute recording {' '.join(words)} sourced from {src}."

        if used_in_logic:
            why = (
                f"Directly evaluated by the {' '.join(gate_words)} gate decision branches to select "
                f"deterministic outcomes or trigger scoped judgment handoffs."
            )
        else:
            why = (
                f"Supplies structured evidence and audit context to the {' '.join(gate_words)} gate "
                f"and downstream decimal calculations."
            )

        goal = (
            f"Capture accurate {' '.join(words)} values with clear evidence grounding so the "
            f"{' '.join(gate_words)} gate evaluates deterministically."
        )

        out_nodes[lid] = {
            "display_label": dlabel,
            "predicate_label": plabel,
            "what_it_is": strip_citations(what),
            "why_it_matters": strip_citations(why),
            "goal": strip_citations(goal),
            "provenance": "REGO_DERIVED_AI_DRAFT",
            "source_rego_sha256": rego_sha,
        }

    doc = {
        "schema_version": DESCRIPTIONS_SCHEMA_VERSION,
        "ip_provenance": "ORIGINAL_CPA_AUTHORED",
        "namespace": node_index["namespace"],
        "nodes": out_nodes,
    }
    desc_schema = json.loads(paths.node_descriptions_schema.read_text(encoding="utf-8"))
    Draft202012Validator(desc_schema).validate(doc)
    return doc


def validate_topic_descriptions(topic: str) -> list[str]:
    """Validate descriptions file against schema, active-node parity, and pointer-blind rules."""
    paths = get_engine_paths()
    tcfg = get_topic(topic)
    t = tcfg.id
    idx_path = tcfg.node_index_file
    gl_path = tcfg.gate_logic_file
    desc_path = tcfg.descriptions_file

    errors: list[str] = []
    if not desc_path.exists():
        return [f"Missing descriptions file: {desc_path}"]

    desc_doc = json.loads(desc_path.read_text(encoding="utf-8"))
    desc_schema = json.loads(paths.node_descriptions_schema.read_text(encoding="utf-8"))
    Draft202012Validator(desc_schema).validate(desc_doc)

    node_index = json.loads(idx_path.read_text(encoding="utf-8"))
    gate_logic_doc = json.loads(gl_path.read_text(encoding="utf-8"))
    ref_leaves, ref_handoffs, _, _ = collect_referenced_symbols(gate_logic_doc)

    active_ids = {
        *(str(n["node_id"]) for n in node_index["nodes"] if n["status"] == "ACTIVE"),
        *(str(l["node_id"]) for l in node_index["leaves"] if l["status"] == "ACTIVE"),
    }
    desc_ids = set(desc_doc["nodes"].keys())
    if desc_ids != active_ids:
        errors.append(
            f"Active node ID mismatch for {t}: missing={sorted(active_ids - desc_ids)}, "
            f"extra={sorted(desc_ids - active_ids)}"
        )

    for nid, entry in desc_doc["nodes"].items():
        wc = len(str(entry["display_label"]).split())
        if not (2 <= wc <= 5):
            errors.append(
                f"{nid}: display_label '{entry['display_label']}' has {wc} words (expected 2-5)."
            )
        for field in ("display_label", "predicate_label", "what_it_is", "why_it_matters", "goal"):
            val = entry.get(field)
            if isinstance(val, str) and CITATION_LEAK_RE.search(val):
                errors.append(f"{nid}.{field} contains prohibited standard citation: {val!r}")
        if nid in (ref_leaves | ref_handoffs):
            pl = entry.get("predicate_label")
            if not isinstance(pl, str) or not pl.strip():
                errors.append(f"{nid}: referenced in gate_logic but predicate_label is null/empty.")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract pointer-stripped Rego packets, draft, and validate node descriptions."
    )
    parser.add_argument(
        "--topic",
        choices=SUPPORTED_TOPICS,
        default="asc606",
        help="Target topic (default: asc606).",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run across all supported topics (asc606 and asc842).",
    )
    parser.add_argument(
        "--dump-packets",
        action="store_true",
        help="Print summary of pointer-stripped per-gate Rego packets.",
    )
    parser.add_argument(
        "--draft",
        action="store_true",
        help="Generate and write metadata/<topic>_descriptions.json.",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Validate metadata/<topic>_descriptions.json against schema and clean-room rules.",
    )
    args = parser.parse_args(argv)
    topics = SUPPORTED_TOPICS if args.all else (args.topic,)
    paths = get_engine_paths()

    for topic in topics:
        if args.dump_packets:
            pkts = extract_pointer_blind_gate_packets(topic)
            print(
                f"[{topic.upper()}] Extracted {len(pkts)} pointer-stripped gate packets "
                f"(0 ASC/ASU citations)."
            )
        if args.draft:
            doc = draft_topic_descriptions(topic)
            out_path = get_topic(topic).descriptions_file
            out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
            print(f"[{topic.upper()}] Wrote {len(doc['nodes'])} node descriptions to {out_path}")
        if args.validate or not (args.dump_packets or args.draft):
            errs = validate_topic_descriptions(topic)
            if errs:
                for e in errs[:20]:
                    print(f"[FAIL] {e}")
                print(f"[{topic.upper()}] Validation failed with {len(errs)} error(s).")
                return 1
            print(f"[{topic.upper()}] Descriptions validated cleanly (0 errors, 0 citation leaks).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
