"""Contracts for the CVE-first, independently identified DB-record model."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from factory.hashing import sha256_file
from factory.signature_identity import new_record_id, record_sha256
from factory.yara_engine import source_from_packs
from tools import production_db
from tools.production_db import ReleaseRejected

CVE_A = "CVE-2026-12345"
CVE_B = "CVE-2026-67890"
CVE_TEST = "CVE-2026-77777"
PATTERN = "90 " * 27 + "90"
PLATFORM = {
    "os": "linux",
    "format": "ELF",
    "arch": "x86-64",
    "bits": 64,
    "abi": "sysv"
}


def _pack(cve, records):
    pack = {"schema_version": 3, "cve": cve, "records": records}
    return pack


def _record(cve, key, channel="production", pattern=PATTERN):
    return {
        "record_id":
            new_record_id(cve, key),
        "channel":
            channel,
        "source_type":
            "manual",
        "platform":
            dict(PLATFORM),
        "rules": [{
            "id": f"{key}-pattern",
            "hex": pattern,
            "length": 28,
            "fixed_bytes": 28
        }],
    }


def _write_cve(root: Path, cve: str, records=None):
    folder = root / cve
    folder.mkdir()
    pack = _pack(cve, records or [_record(cve, "default")])
    (folder / "pack.json").write_text(json.dumps(pack))
    (folder / "rules-exec.yar").write_text(source_from_packs([pack]))
    return folder


def test_identical_pattern_is_duplicated_as_independent_cve_records():
    first = _pack(CVE_A, [_record(CVE_A, "default")])
    second = _pack(CVE_B, [_record(CVE_B, "default")])
    first_id = first["records"][0]["record_id"]
    second_id = second["records"][0]["record_id"]
    assert first_id != second_id
    source = source_from_packs([first, second])
    assert source.count("rule VI_") == 2
    assert source.count("{ " + PATTERN + " }") == 2
    assert source.count('cve = "CVE-2026-12345"') == 1
    assert source.count('cve = "CVE-2026-67890"') == 1
    assert "cves =" not in source


def test_one_cve_can_own_multiple_independent_records():
    pack = _pack(CVE_A, [
        _record(CVE_A, "x86-o2"),
        _record(CVE_A, "x86-o3", pattern="91 " * 27 + "91"),
    ])
    source = source_from_packs([pack])
    assert source.count("rule VI_") == 2
    assert source.count(f'cve = "{CVE_A}"') == 2
    assert len({record["record_id"] for record in pack["records"]}) == 2


def test_record_digest_is_independent_of_sibling_record_edits():
    first = _record(CVE_A, "x86-o2")
    second = _record(CVE_A, "x86-o3", pattern="91 " * 27 + "91")
    before = record_sha256(first)
    second["notes"] = "Changed without touching the first record"
    assert record_sha256(first) == before
    assert record_sha256(second) != before


@pytest.mark.parametrize("mutation", [
    lambda pack: pack.update(cve='CVE-2026-12345" } rule injected {'),
    lambda pack: pack["records"][0].update(channel="candidate"),
    lambda pack: pack["records"][0].update(record_id="shared-signature"),
    lambda pack: pack["records"][0].update(cves=[CVE_A, CVE_B]),
])
def test_invalid_record_ownership_or_channel_fails_closed(mutation):
    pack = _pack(CVE_A, [_record(CVE_A, "default")])
    mutation(pack)
    with pytest.raises(ValueError):
        source_from_packs([pack])


def test_duplicate_record_id_cannot_be_compiled_twice():
    pack = _pack(CVE_A, [_record(CVE_A, "default")])
    with pytest.raises(ValueError,
                       match="duplicate database record identifier"):
        source_from_packs([pack, pack])


def test_duplicate_record_id_in_index_is_rejected_after_rehash(
        tmp_path, monkeypatch):
    root = tmp_path / "repo"
    signatures = root / "signatures"
    signatures.mkdir(parents=True)
    _write_cve(signatures, CVE_A, [_record(CVE_A, "default")])
    _write_cve(signatures, CVE_B, [_record(CVE_B, "default")])
    _write_cve(signatures, CVE_TEST,
               [_record(CVE_TEST, "test", channel="test")])

    scanner = tmp_path / "scanner"
    scanner.write_text("native scanner stub")
    scanner.chmod(0o755)
    compiled_rules = {"count": 0}

    def scanner_boundary(args, **_):
        if args[1] == "compile":
            source = Path(args[args.index("--rules") + 1]).read_text()
            compiled_rules["count"] = source.count("rule VI_")
            Path(args[args.index("--output") +
                      1]).write_bytes(b"compiled fixture")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if args[1] == "verify":
            return SimpleNamespace(returncode=0,
                                   stdout=json.dumps({
                                       "engine": "yara-x",
                                       "rules": compiled_rules["count"]
                                   }),
                                   stderr="")
        raise AssertionError(args)

    monkeypatch.setattr(production_db.subprocess, "run", scanner_boundary)
    output = tmp_path / "database"
    production_db.assemble_git_tree(signatures, output, scanner)
    index = json.loads((output / "index.json").read_text())
    assert production_db.verify_release(output)["record_count"] == 2

    # Re-signing the outer hashes cannot make a duplicate record ID valid.
    index["entries"][1]["record_id"] = index["entries"][0]["record_id"]
    (output / "index.json").write_text(json.dumps(index))
    (output / "SHA256SUMS").write_text("".join(
        f"{sha256_file(output / name)}  {name}\n"
        for name in sorted(production_db.ARTIFACTS)))
    with pytest.raises(ReleaseRejected, match="duplicate database record ID"):
        production_db.verify_release(output)


FIXED_PATTERN = "91 " * 27 + "91"


def _with_fixed(cve, fixed=(FIXED_PATTERN,)):
    record = _record(cve, "default", channel="test")
    record["fixed_rules"] = [{
        "id": f"{cve}-fixed-{index:02d}",
        "hex": text,
        "length": len(text.split()),
        "fixed_bytes": sum("?" not in token for token in text.split()),
    } for index, text in enumerate(fixed)]
    return record


def test_fixed_form_overrides_a_vulnerable_match_in_the_rule_condition():
    source = source_from_packs([_pack(CVE_A, [_with_fixed(CVE_A)])])
    assert "$v0 = {" in source and "$f0 = {" in source
    assert "any of ($v*) and not any of ($f*)" in source
    plain = source_from_packs([_pack(CVE_B, [_record(CVE_B, "default")])])
    assert "$f0" not in plain and "    any of them\n" in plain


@pytest.mark.parametrize("fixed", [[], [{"hex": "not hex"}], "90 90"])
def test_malformed_fixed_rules_fail_closed(fixed):
    record = _record(CVE_A, "default")
    record["fixed_rules"] = fixed
    with pytest.raises(ValueError):
        source_from_packs([_pack(CVE_A, [record])])


def test_fixed_patterns_obey_the_same_release_gate(tmp_path):
    folder = _write_cve(tmp_path, CVE_A, [_with_fixed(CVE_A)])
    pack = json.loads((folder / "pack.json").read_text())
    production_db.validate_source_pack(pack,
                                       folder / "rules-exec.yar",
                                       packfile=folder / "pack.json")
    weak = _with_fixed(CVE_B, fixed=("91 " * 10 + "91",))
    folder = _write_cve(tmp_path, CVE_B, [weak])
    with pytest.raises(ReleaseRejected, match="weak pattern"):
        production_db.validate_source_pack(json.loads(
            (folder / "pack.json").read_text()),
                                           folder / "rules-exec.yar",
                                           packfile=folder / "pack.json")


def test_pattern_ids_are_unique_across_vulnerable_and_fixed_rules(tmp_path):
    record = _with_fixed(CVE_A)
    record["fixed_rules"][0]["id"] = record["rules"][0]["id"]
    folder = _write_cve(tmp_path, CVE_A, [record])
    with pytest.raises(ReleaseRejected, match="duplicate/invalid pattern ID"):
        production_db.validate_source_pack(json.loads(
            (folder / "pack.json").read_text()),
                                           folder / "rules-exec.yar",
                                           packfile=folder / "pack.json")


def test_index_pattern_count_includes_fixed_form_patterns(tmp_path):
    signatures = tmp_path / "signatures"
    signatures.mkdir()
    _write_cve(signatures, CVE_A, [_with_fixed(CVE_A)])
    rows = production_db._record_rows(signatures, [CVE_A], "test")
    assert [entry["pattern_count"] for entry, _ in rows] == [2]
    record = _with_fixed(CVE_A)
    record["channel"] = "production"
    pack = _pack(CVE_A, [record])
    folder = signatures / CVE_A
    (folder / "pack.json").write_text(json.dumps(pack))
    (folder / "rules-exec.yar").write_text(source_from_packs([pack]))
    with pytest.raises(ReleaseRejected, match="unsafe in production"):
        production_db.validate_source_pack(pack,
                                           folder / "rules-exec.yar",
                                           packfile=folder / "pack.json")
