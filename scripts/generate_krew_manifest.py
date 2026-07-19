#!/usr/bin/env python3
"""Render the krew plugin manifest for a SignalPilot release.

Computes the sha256 of each per-platform release archive and renders
`packaging/krew/signalpilot.yaml.tmpl` with the release version + checksums.

Usage:
    python3 scripts/generate_krew_manifest.py \
        --version v0.2.0 \
        --artifacts-dir artifacts \
        --output packaging/krew/signalpilot.yaml

`--artifacts-dir` is searched recursively for the platform archives produced
by the release workflow (signalpilot_<goos>_<goarch>.tar.gz / .zip).
"""
from __future__ import annotations

import argparse
import hashlib
import string
import sys
from pathlib import Path

# (template placeholder, goos, goarch, archive filename)
PLATFORMS = [
    ("DARWIN_ARM64_SHA256", "darwin", "arm64", "signalpilot_darwin_arm64.tar.gz"),
    ("DARWIN_AMD64_SHA256", "darwin", "amd64", "signalpilot_darwin_amd64.tar.gz"),
    ("LINUX_AMD64_SHA256", "linux", "amd64", "signalpilot_linux_amd64.tar.gz"),
    ("LINUX_ARM64_SHA256", "linux", "arm64", "signalpilot_linux_arm64.tar.gz"),
    ("WINDOWS_AMD64_SHA256", "windows", "amd64", "signalpilot_windows_amd64.zip"),
]


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_archive(artifacts_dir: Path, filename: str) -> Path:
    matches = list(artifacts_dir.rglob(filename))
    if not matches:
        raise FileNotFoundError(
            f"Could not find '{filename}' under {artifacts_dir}. "
            f"Did the build-binaries job produce it?"
        )
    return matches[0]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Release tag, e.g. v0.2.0")
    parser.add_argument("--artifacts-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--template",
        type=Path,
        default=Path(__file__).resolve().parent.parent
        / "packaging"
        / "krew"
        / "signalpilot.yaml.tmpl",
    )
    args = parser.parse_args()

    values: dict[str, str] = {"VERSION": args.version.lstrip("v")}
    for placeholder, _goos, _goarch, filename in PLATFORMS:
        archive = find_archive(args.artifacts_dir, filename)
        values[placeholder] = sha256_of(archive)
        print(f"{filename}: {values[placeholder]}", file=sys.stderr)

    template = args.template.read_text(encoding="utf-8")
    rendered = string.Template(template).substitute(values)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"Wrote {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
