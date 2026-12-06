"""Render canonical YARA-X rule source from CVE-owned database records."""
from __future__ import annotations

from .patterns import HEX_PATTERN
from .signature_identity import cve_pack_records, is_supported_platform


def _normalized_patterns(cve: str, record_id: str, rules: object,
                         kind: str) -> list[str]:
    """Validated, upper-cased hex of a record's pattern list."""
    if not isinstance(rules, list) or not rules:
        raise ValueError(f"{cve}/{record_id}: {kind} pattern collection")
    normalized = []
    for rule in rules:
        pattern = rule.get("hex") if isinstance(rule, dict) else None
        if not isinstance(pattern, str) or not HEX_PATTERN.fullmatch(pattern):
            raise ValueError(f"{cve}/{record_id}: invalid hexadecimal pattern")
        normalized.append(" ".join(pattern.upper().split()))
    return normalized


def source_from_packs(packs: list[dict]) -> str:
    """Render deterministic YARA rules for the supplied CVE records."""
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
            if not is_supported_platform(record.get("platform")):
                raise ValueError(f"{cve}/{record_id}: unsupported ELF platform")
            vulnerable = _normalized_patterns(cve, record_id,
                                              record.get("rules"), "empty")
            fixed = (_normalized_patterns(cve, record_id, record["fixed_rules"],
                                          "empty fixed")
                     if "fixed_rules" in record else [])
            output.extend([
                f"rule {record_id} {{",
                "  meta:",
                f'    cve = "{cve}"',
                f'    channel = "{channel}"',
                "  strings:",
            ])
            for index, pattern in enumerate(vulnerable):
                output.append(f"    $v{index} = {{ {pattern} }}")
            for index, pattern in enumerate(fixed):
                output.append(f"    $f{index} = {{ {pattern} }}")
            # Test-channel diagnostic only: a range-wide veto cannot establish
            # that a separate vulnerable copy is absent.
            condition = ("any of ($v*) and not any of ($f*)"
                         if fixed else "any of them")
            output.extend(["  condition:", f"    {condition}", "}"])
    return "\n".join(output) + ("\n" if output else "")
