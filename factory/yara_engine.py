"""Render canonical YARA-X rule source from CVE-owned database records."""
from __future__ import annotations

from .patterns import HEX_PATTERN
from .signature_identity import (CHANNELS, cve_pack_records,
                                 is_supported_platform)


def source_from_packs(packs: list[dict], *, channels=None) -> str:
    """Render deterministic YARA rules; each record belongs to one CVE only.

    ``channels=None`` renders every record. A production database includes only
    production records; a test database may include both channels.
    """
    selected_channels = None if channels is None else set(channels)
    if selected_channels is not None and not selected_channels <= CHANNELS:
        raise ValueError("unsupported database channel")
    output = []
    seen = set()
    ordered = sorted(packs, key=lambda item: item.get("cve", ""))
    for pack in ordered:
        records = cve_pack_records(pack)  # envelope, record IDs and channels
        cve = pack["cve"]
        for record in sorted(records, key=lambda item: item["record_id"]):
            record_id = record["record_id"]
            if record_id in seen:
                raise ValueError(
                    f"duplicate database record identifier: {record_id}")
            seen.add(record_id)
            channel = record["channel"]
            if selected_channels is not None and channel not in selected_channels:
                continue
            if not is_supported_platform(record.get("platform")):
                raise ValueError(f"{cve}/{record_id}: unsupported ELF platform")
            patterns = record.get("rules")
            if not isinstance(patterns, list) or not patterns:
                raise ValueError(f"{cve}/{record_id}: empty pattern collection")
            normalized = []
            for rule in patterns:
                pattern = rule.get("hex") if isinstance(rule, dict) else None
                if not isinstance(pattern,
                                  str) or not HEX_PATTERN.fullmatch(pattern):
                    raise ValueError(
                        f"{cve}/{record_id}: invalid hexadecimal pattern")
                normalized.append(" ".join(pattern.upper().split()))
            output.extend([
                f"rule {record_id} {{",
                "  meta:",
                f'    cve = "{cve}"',
                f'    channel = "{channel}"',
                "  strings:",
            ])
            for index, pattern in enumerate(normalized):
                output.append(f"    $v{index} = {{ {pattern} }}")
            output.extend(["  condition:", "    any of them", "}"])
    return "\n".join(output) + ("\n" if output else "")
