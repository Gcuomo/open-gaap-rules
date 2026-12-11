"""OPA WebAssembly (WASM) Bundle Builder for open-gaap-rules.

Compiles the ASC 606 Rego v1 policy and data into a portable WebAssembly bundle
using ``opa build -t wasm`` (via WSL on Windows or native ``opa`` on POSIX),
extracts ``policy.wasm`` and ``data.json`` into ``dist/asc606-bundle/``, ensures
``tree_manifest.json`` is up to date, and emits ``bundle_meta.json`` with SHA-256
integrity digests.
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

# Ensure sibling script import works whether invoked via path or module
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from export_tree_manifest import MANIFEST_SCHEMA_VERSION, export_tree_manifest  # noqa: E402

DEFAULT_ENTRYPOINTS: tuple[str, ...] = (
    "usgaap/asc606/pipeline/decision",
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


def build_wasm_bundle(
    *,
    output_dir: Path | str | None = None,
    include_step_entrypoints: bool = False,
    opa_cmd: Sequence[str] | None = None,
) -> dict[str, object]:
    """Build ``policy.wasm``, ``data.json``, ``tree_manifest.json``, and ``bundle_meta.json``."""
    engine_root = get_engine_root()
    out_dir = (
        Path(output_dir).resolve()
        if output_dir is not None
        else (engine_root / "dist" / "asc606-bundle").resolve()
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Export & validate tree_manifest.json
    manifest_path = export_tree_manifest(out_dir / "tree_manifest.json")

    # 2. Build OPA WASM bundle using POSIX relative paths inside engine_root
    resolved_cmd = resolve_opa_command(opa_cmd)
    entrypoints = list(DEFAULT_ENTRYPOINTS)
    if include_step_entrypoints:
        entrypoints.extend(LAYER0_EXTRA_ENTRYPOINTS)

    # Always build bundle.tar.gz to a POSIX path relative to engine_root if inside it;
    # otherwise build inside engine_root/dist/.tmp_bundle.tar.gz and move to out_dir.
    rel_bundle_in_root: Path | None = None
    try:
        rel_out = out_dir.relative_to(engine_root)
        posix_bundle_target = (rel_out / "bundle.tar.gz").as_posix()
        local_bundle_path = out_dir / "bundle.tar.gz"
    except ValueError:
        rel_bundle_in_root = Path("dist") / "_tmp_wasm_bundle.tar.gz"
        (engine_root / "dist").mkdir(parents=True, exist_ok=True)
        posix_bundle_target = rel_bundle_in_root.as_posix()
        local_bundle_path = engine_root / rel_bundle_in_root

    cmd = [*resolved_cmd, "build", "-t", "wasm"]
    for ep in entrypoints:
        cmd.extend(["-e", ep])
    cmd.extend(["-o", posix_bundle_target, "data/", "rego/"])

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

    # 3. Extract policy.wasm and data.json from bundle.tar.gz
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
                    data_path.write_bytes(src.read())
                    extracted_data = True
        if not extracted_wasm:
            raise RuntimeError("OPA WASM archive did not contain policy.wasm.")
        if not extracted_data:
            # Ensure data.json always exists even if empty
            data_path.write_text("{}", encoding="utf-8")

    if rel_bundle_in_root is not None and local_bundle_path.exists():
        # Copy bundle.tar.gz into requested out_dir and clean temporary file
        (out_dir / "bundle.tar.gz").write_bytes(local_bundle_path.read_bytes())
        local_bundle_path.unlink()

    # 4. Write bundle_meta.json with SHA-256 digests
    meta = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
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
    meta_path = out_dir / "bundle_meta.json"
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build OPA WebAssembly bundle + tree manifest into dist/asc606-bundle/."
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Target output directory (default: dist/asc606-bundle).",
    )
    parser.add_argument(
        "--include-step-entrypoints",
        action="store_true",
        help="Also compile individual step0..step5 decision entrypoints into the WASM module.",
    )
    args = parser.parse_args(argv)
    meta = build_wasm_bundle(
        output_dir=args.output_dir,
        include_step_entrypoints=args.include_step_entrypoints,
    )
    print(
        f"Built OPA WASM bundle (policy.wasm={meta['wasm_bytes']} bytes, "
        f"opa={meta['opa_version']}, wasm_sha256={str(meta['wasm_sha256'])[:12]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
