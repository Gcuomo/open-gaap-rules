"""OPA WebAssembly (WASM) Bundle Builder for open-gaap-rules.

Compiles three strictly isolated WebAssembly bundles via ``opa build -t wasm``:
1. ``dist/asc606-bundle/``: Scoped strictly to ``data/`` and ``rego/usgaap/asc606/``
   with entrypoints ``usgaap/asc606/pipeline/decision``,
   ``usgaap/asc606/pipeline/proof_trace``, and
   ``usgaap/asc606/overlays/contract_modifications/decision`` (plus
   ``tree_manifest.json`` and ``bundle_meta.json``).
2. ``dist/asc842-bundle/``: Scoped strictly to ``data/`` and ``rego/usgaap/asc842/``
   with entrypoints ``usgaap/asc842/pipeline/decision`` and
   ``usgaap/asc842/pipeline/proof_trace`` (plus ``tree_manifest.json`` and
   ``bundle_meta.json``).
3. ``dist/meta-router-bundle/``: Lightweight bundle compiling ONLY
   ``rego/usgaap/meta/precedence.rego`` (``-e usgaap/meta/precedence/decision``)
   with zero ``data/`` bloat and its own ``bundle_meta.json``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from open_gaap_rules.opa_runner import resolve_opa_command
from open_gaap_rules.paths import (
    get_engine_git_sha,
    get_engine_root,
    get_engine_version,
)
from open_gaap_rules.topics import get_topic, load_topics

# Ensure sibling script import works whether invoked via path or module
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from export_tree_manifest import MANIFEST_SCHEMA_VERSION, export_tree_manifest  # noqa: E402

DEFAULT_ENTRYPOINTS: tuple[str, ...] = (
    "usgaap/asc606/pipeline/decision",
    "usgaap/asc606/pipeline/proof_trace",
    "usgaap/asc606/overlays/contract_modifications/decision",
)

LAYER0_EXTRA_ENTRYPOINTS: tuple[str, ...] = (
    "usgaap/asc606/step0_scope/decision",
    "usgaap/asc606/step1_contract/decision",
    "usgaap/asc606/step2_obligations/decision",
    "usgaap/asc606/step3_price/decision",
    "usgaap/asc606/step4_allocation/decision",
    "usgaap/asc606/step5_recognition/decision",
)

ASC842_DEFAULT_ENTRYPOINTS: tuple[str, ...] = (
    "usgaap/asc842/pipeline/decision",
    "usgaap/asc842/pipeline/proof_trace",
)

META_ROUTER_ENTRYPOINTS: tuple[str, ...] = (
    "usgaap/meta/precedence/decision",
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_opa_version(opa_cmd: Sequence[str]) -> str:
    proc = subprocess.run(
        [*opa_cmd, "version"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode == 0:
        for line in proc.stdout.splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
    return "unknown"


def _compile_and_extract_wasm(
    *,
    engine_root: Path,
    out_dir: Path,
    entrypoints: Sequence[str],
    source_paths: Sequence[str],
    opa_cmd: Sequence[str],
    tmp_name: str,
) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)

    rel_bundle_in_root: Path | None = None
    try:
        rel_out = out_dir.relative_to(engine_root)
        posix_bundle_target = (rel_out / "bundle.tar.gz").as_posix()
        local_bundle_path = out_dir / "bundle.tar.gz"
    except ValueError:
        rel_bundle_in_root = Path("dist") / tmp_name
        (engine_root / "dist").mkdir(parents=True, exist_ok=True)
        posix_bundle_target = rel_bundle_in_root.as_posix()
        local_bundle_path = engine_root / rel_bundle_in_root

    cmd = [*opa_cmd, "build", "-t", "wasm"]
    for ep in entrypoints:
        cmd.extend(["-e", ep])
    cmd.extend(["-o", posix_bundle_target, *source_paths])

    proc = subprocess.run(
        cmd,
        cwd=str(engine_root),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"OPA WASM build failed (exit {proc.returncode}): "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )

    wasm_path = out_dir / "policy.wasm"
    data_path = out_dir / "data.json"
    with tarfile.open(local_bundle_path, "r:gz") as tf:
        extracted_wasm = False
        extracted_data = False
        for member in tf.getmembers():
            clean_name = member.name.lstrip("./")
            if clean_name == "policy.wasm":
                src = tf.extractfile(member)
                if src is not None:
                    wasm_path.write_bytes(src.read())
                    extracted_wasm = True
            elif clean_name == "data.json":
                src = tf.extractfile(member)
                if src is not None:
                    data_path.write_bytes(src.read().replace(b"\r\n", b"\n"))
                    extracted_data = True
        if not extracted_wasm:
            raise RuntimeError("OPA WASM archive did not contain policy.wasm.")
        if not extracted_data:
            data_path.write_text("{}", encoding="utf-8", newline="\n")

    if rel_bundle_in_root is not None and local_bundle_path.exists():
        (out_dir / "bundle.tar.gz").write_bytes(local_bundle_path.read_bytes())
        local_bundle_path.unlink()

    return wasm_path, data_path


def build_topic_wasm_bundle(
    topic_id: str,
    *,
    output_dir: Path | str | None = None,
    include_step_entrypoints: bool = False,
    opa_cmd: Sequence[str] | None = None,
) -> dict[str, object]:
    """Build an isolated topic WASM bundle driven by ``governance/topics.json``."""
    engine_root = get_engine_root()
    tcfg = get_topic(topic_id, repo_root=engine_root)
    out_dir = (
        Path(output_dir).resolve()
        if output_dir is not None
        else tcfg.bundle_dir_path.resolve()
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Export & validate topic tree_manifest.json
    manifest_path = export_tree_manifest(out_dir / "tree_manifest.json", topic=tcfg.id)

    # 2. Build OPA WASM bundle scoped strictly to topic source paths
    resolved_cmd = resolve_opa_command(opa_cmd)
    entrypoints = list(tcfg.opa_entrypoints)
    if include_step_entrypoints and tcfg.opa_extra_entrypoints:
        entrypoints.extend(tcfg.opa_extra_entrypoints)

    wasm_path, data_path = _compile_and_extract_wasm(
        engine_root=engine_root,
        out_dir=out_dir,
        entrypoints=entrypoints,
        source_paths=tcfg.opa_source_paths,
        opa_cmd=resolved_cmd,
        tmp_name=f"_tmp_{tcfg.id}_wasm_bundle.tar.gz",
    )

    meta: dict[str, object] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "bundle_scope": tcfg.bundle_scope,
        "engine_version": get_engine_version(),
        "engine_git_sha": get_engine_git_sha(),
        "opa_version": _detect_opa_version(resolved_cmd),
        "entrypoints": entrypoints,
        "wasm_bytes": wasm_path.stat().st_size,
        "manifest_sha256": _sha256_file(manifest_path),
        "wasm_sha256": _sha256_file(wasm_path),
        "data_sha256": _sha256_file(data_path),
        "built_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    (out_dir / "bundle_meta.json").write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return meta


def build_wasm_bundle(
    *,
    output_dir: Path | str | None = None,
    include_step_entrypoints: bool = False,
    opa_cmd: Sequence[str] | None = None,
) -> dict[str, object]:
    """Build scoped ``asc606-bundle`` (backwards-compatible wrapper over topic registry)."""
    return build_topic_wasm_bundle(
        "asc606",
        output_dir=output_dir,
        include_step_entrypoints=include_step_entrypoints,
        opa_cmd=opa_cmd,
    )


def build_asc842_wasm_bundle(
    *,
    output_dir: Path | str | None = None,
    opa_cmd: Sequence[str] | None = None,
) -> dict[str, object]:
    """Build scoped ``asc842-bundle`` (backwards-compatible wrapper over topic registry)."""
    return build_topic_wasm_bundle(
        "asc842",
        output_dir=output_dir,
        opa_cmd=opa_cmd,
    )


def build_meta_router_wasm_bundle(
    *,
    output_dir: Path | str | None = None,
    opa_cmd: Sequence[str] | None = None,
) -> dict[str, object]:
    """Build separate lightweight ``meta-router-bundle`` compiling ``rego/usgaap/meta/precedence.rego``."""
    engine_root = get_engine_root()
    out_dir = (
        Path(output_dir).resolve()
        if output_dir is not None
        else (engine_root / "dist" / "meta-router-bundle").resolve()
    )
    resolved_cmd = resolve_opa_command(opa_cmd)
    entrypoints = list(META_ROUTER_ENTRYPOINTS)

    wasm_path, data_path = _compile_and_extract_wasm(
        engine_root=engine_root,
        out_dir=out_dir,
        entrypoints=entrypoints,
        source_paths=("rego/usgaap/meta/precedence.rego",),
        opa_cmd=resolved_cmd,
        tmp_name="_tmp_meta_router_bundle.tar.gz",
    )

    meta: dict[str, object] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "bundle_scope": "usgaap.meta.precedence",
        "engine_version": get_engine_version(),
        "engine_git_sha": get_engine_git_sha(),
        "opa_version": _detect_opa_version(resolved_cmd),
        "entrypoints": entrypoints,
        "wasm_bytes": wasm_path.stat().st_size,
        "wasm_sha256": _sha256_file(wasm_path),
        "data_sha256": _sha256_file(data_path),
        "built_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    (out_dir / "bundle_meta.json").write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return meta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build isolated OPA WebAssembly bundles for ASC 606, ASC 842, and the Meta Precedence Router."
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Target output directory for ASC 606 bundle (default: dist/asc606-bundle).",
    )
    parser.add_argument(
        "--asc842-output-dir",
        default=None,
        help="Target output directory for ASC 842 bundle (default: dist/asc842-bundle).",
    )
    parser.add_argument(
        "--asc718-output-dir",
        default=None,
        help="Target output directory for ASC 718 bundle (default: dist/asc718-bundle).",
    )
    parser.add_argument(
        "--asc805-output-dir",
        default=None,
        help="Target output directory for ASC 805 bundle (default: dist/asc805-bundle).",
    )
    parser.add_argument(
        "--asc350-output-dir",
        default=None,
        help="Target output directory for ASC 350 bundle (default: dist/asc350-bundle).",
    )
    parser.add_argument(
        "--meta-output-dir",
        default=None,
        help="Target output directory for Meta Router bundle (default: dist/meta-router-bundle).",
    )
    parser.add_argument(
        "--topic",
        action="append",
        default=None,
        help="Optional topic id(s) to build (e.g. --topic asc718). Defaults to all active topics.",
    )
    parser.add_argument(
        "--skip-asc842",
        action="store_true",
        help="Skip building the ASC 842 bundle.",
    )
    parser.add_argument(
        "--skip-asc718",
        action="store_true",
        help="Skip building the ASC 718 bundle.",
    )
    parser.add_argument(
        "--skip-asc805",
        action="store_true",
        help="Skip building the ASC 805 bundle.",
    )
    parser.add_argument(
        "--skip-asc350",
        action="store_true",
        help="Skip building the ASC 350 bundle.",
    )
    parser.add_argument(
        "--skip-meta-router",
        action="store_true",
        help="Skip building the Meta Router bundle.",
    )
    parser.add_argument(
        "--include-step-entrypoints",
        action="store_true",
        help="Also compile individual step0..step5 decision entrypoints into the ASC 606 WASM module.",
    )
    args = parser.parse_args(argv)

    selected_topics = {t.strip().lower() for t in args.topic} if args.topic else None
    custom_dirs = {
        "asc606": args.output_dir,
        "asc842": args.asc842_output_dir,
        "asc718": args.asc718_output_dir,
        "asc805": args.asc805_output_dir,
        "asc350": args.asc350_output_dir,
    }
    for tcfg in load_topics(status="active"):
        if selected_topics is not None and tcfg.id not in selected_topics:
            continue
        if tcfg.id == "asc842" and args.skip_asc842:
            continue
        if tcfg.id == "asc718" and args.skip_asc718:
            continue
        if tcfg.id == "asc805" and args.skip_asc805:
            continue
        if tcfg.id == "asc350" and args.skip_asc350:
            continue
        tmeta = build_topic_wasm_bundle(
            tcfg.id,
            output_dir=custom_dirs.get(tcfg.id),
            include_step_entrypoints=(tcfg.id == "asc606" and args.include_step_entrypoints),
        )
        print(
            f"Built {tcfg.code} WASM bundle (policy.wasm={tmeta['wasm_bytes']} bytes, "
            f"opa={tmeta['opa_version']}, wasm_sha256={str(tmeta['wasm_sha256'])[:12]}...)"
        )

    if not args.skip_meta_router:
        meta_router = build_meta_router_wasm_bundle(output_dir=args.meta_output_dir)
        print(
            f"Built Meta Router WASM bundle (policy.wasm={meta_router['wasm_bytes']} bytes, "
            f"opa={meta_router['opa_version']}, wasm_sha256={str(meta_router['wasm_sha256'])[:12]}...)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
