#!/usr/bin/env python3
"""Option B Dynamic File Generator entrypoint for Adwa CTF (patch-that-wasnt).

Reads FLAG / ADWA_FLAG / CHALLENGE_FLAG from the environment, generates the
personalized forensics artifact bundle, writes it to OUTPUT_PATH or
/output/<OUTPUT_FILENAME> (or individual files when OUTPUT_FILENAMES is set),
and exits immediately with status code 0.
"""
import os
import shutil
import zipfile
from pathlib import Path

from tools.gen_artifacts import _resolve_flag, generate_artifacts

ARTIFACT_NAMES = (
    "host-fs-slice.tar",
    "stat-dump.txt",
    "edge-cache-access.log",
    "capture.pcap",
)


def _write_zip(src_dir: Path, dst_zip: Path) -> None:
    dst_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dst_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in ARTIFACT_NAMES:
            zf.write(src_dir / name, arcname=name)


def main() -> None:
    flag = _resolve_flag()

    output_filenames = os.environ.get("OUTPUT_FILENAMES", "").strip()
    output_path_env = os.environ.get("OUTPUT_PATH", "").strip()
    output_filename = os.environ.get("OUTPUT_FILENAME", "").strip() or "patch-that-wasnt.zip"

    if output_path_env:
        base_out_dir = Path(output_path_env).parent
    else:
        base_out_dir = Path("/output")

    base_out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = base_out_dir / ".work_patch_that_wasnt"
    if work_dir.exists():
        shutil.rmtree(work_dir)

    try:
        generate_artifacts(work_dir, flag)

        if output_filenames:
            for raw_name in output_filenames.split(","):
                name = raw_name.strip()
                if not name:
                    continue
                target = Path("/output") / Path(name).name
                if target.suffix == ".zip":
                    _write_zip(work_dir, target)
                elif (work_dir / target.name).is_file():
                    shutil.copy2(work_dir / target.name, target)
                else:
                    raise ValueError(f"Requested unknown OUTPUT_FILENAMES item: {name!r}")
        else:
            dst = Path(output_path_env) if output_path_env else (Path("/output") / output_filename)
            if dst.name in ARTIFACT_NAMES:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(work_dir / dst.name, dst)
            else:
                _write_zip(work_dir, dst)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
