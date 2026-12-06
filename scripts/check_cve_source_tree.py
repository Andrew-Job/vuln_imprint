#!/usr/bin/env python3
"""Validate the CVE signature source tree and global record identities."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from factory.signature_identity import CVE_ID
from tools.production_db import ReleaseRejected, validate_source_pack

ROOT = Path(__file__).resolve().parents[1]


def check(root: Path = ROOT) -> list[str]:
    """Validate all CVE source records and return their CVE IDs."""
    signatures = root / "signatures"
    if not signatures.is_dir() or signatures.is_symlink():
        raise ReleaseRejected("Git signature directory is missing")

    checked = []
    record_ids = set()
    for case in sorted(signatures.iterdir()):
        if case.name == "README.md" and case.is_file(
        ) and not case.is_symlink():
            continue
        if (case.is_symlink() or not case.is_dir() or
                not CVE_ID.fullmatch(case.name)):
            raise ReleaseRejected(
                f"unexpected entry in Git signature tree: {case.name}")
        files = {path.name for path in case.iterdir()}
        if any((case / name).is_symlink() or not (case / name).is_file()
               for name in files):
            raise ReleaseRejected(
                f"{case.name}: source entries must be regular files")
        required = {"pack.json", "rules-exec.yar"}
        if files != required:
            raise ReleaseRejected(
                f"{case.name}: expected pack.json and rules-exec.yar")
        pack_path = case / "pack.json"
        rule_path = case / "rules-exec.yar"
        if any(path.stat().st_size > 1 << 20
               for path in (pack_path, rule_path)):
            raise ReleaseRejected(f"{case.name}: oversized source file")
        try:
            pack = json.loads(pack_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ReleaseRejected(f"{case.name}: invalid pack JSON") from exc
        if not isinstance(pack, dict) or pack.get("cve") != case.name:
            raise ReleaseRejected(f"{case.name}: pack CVE identifier mismatch")
        validate_source_pack(pack, rule_path, packfile=pack_path)
        for record in pack["records"]:
            record_id = record["record_id"]
            if record_id in record_ids:
                raise ReleaseRejected(
                    f"{case.name}: duplicate global record ID {record_id}")
            record_ids.add(record_id)
        checked.append(case.name)
    return checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        checked = check(args.root)
    except (ReleaseRejected, OSError) as exc:
        parser.exit(2, f"SIGNATURE TREE REJECTED: {exc}\n")
    print(f"CVE source tree valid; CVEs: {len(checked)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
