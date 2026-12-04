"""Safety and CVE-owned source-aggregation contracts."""

import pytest

from factory.signature_identity import new_record_id
from factory.yara_engine import source_from_packs


def _pack(cve: str,
          *,
          hex_pattern: str = "48 83 EC 28",
          key: str = "default") -> dict:
    return {
        "schema_version":
            3,
        "cve":
            cve,
        "records": [{
            "record_id": new_record_id(cve, key),
            "channel": "test",
            "source_type": "manual",
            "platform": {
                "os": "linux",
                "format": "ELF",
                "arch": "x86-64",
                "bits": 64,
                "abi": "sysv"
            },
            "rules": [{
                "id": f"{cve}-pattern-0",
                "hex": hex_pattern
            }],
        }],
    }


def test_rule_aggregation_is_deterministic_and_preserves_cve_ownership():
    first = _pack("CVE-2025-10001")
    second = _pack("CVE-2026-20002", hex_pattern="90 90 CC 90")
    merged = source_from_packs([first, second])
    assert merged == source_from_packs([first, second])
    assert merged.count("rule VI_") == 2
    assert merged.count("    any of them") == 2
    assert 'cve = "CVE-2025-10001"' in merged
    assert 'cve = "CVE-2026-20002"' in merged
    assert "cves =" not in merged
    # Matching is by pattern alone: no offset or ELF-header conditions.
    assert "{ 48 83 EC 28 }" in merged
    assert "uint32(" not in merged and 'import "elf"' not in merged


@pytest.mark.parametrize("mutation", [
    lambda pack: pack.update(
        cve='CVE-2025-12345" } rule injected { condition: true }'),
    lambda pack: pack["records"][0].update(channel=
                                           'production"\n condition: true'),
    lambda pack: pack["records"][0]["rules"][0].update(
        hex='48 8B } condition: true'),
])
def test_manifest_fields_cannot_inject_yara_rules(mutation):
    candidate = _pack("CVE-2025-12345")
    mutation(candidate)
    with pytest.raises(ValueError):
        source_from_packs([candidate])


def test_duplicate_record_identifiers_are_rejected():
    pack = _pack("CVE-2025-12345")
    with pytest.raises(ValueError,
                       match="duplicate database record identifier"):
        source_from_packs([pack, pack])
