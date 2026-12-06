"""Production release composition contracts for CVE-owned DB records."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from tools import production_db
from factory.hashing import sha256_file
from tools.production_db import ReleaseRejected

ROOT = Path(__file__).resolve().parents[1]


def _snapshot():
    source = ROOT / 'signatures'
    catalog = sorted(
        path.name for path in source.glob('CVE-*') if path.is_dir())
    packs = [
        json.loads(path.read_text())
        for path in sorted(source.glob('CVE-*/pack.json'))
    ]
    return catalog, packs


def _scanner_stub(tmp_path, monkeypatch):
    scanner = tmp_path / 'scanner'
    scanner.write_text('#!/bin/sh\nexit 1\n')
    scanner.chmod(0o755)
    _catalog, packs = _snapshot()
    record_count = sum(len(pack['records']) for pack in packs)
    operations = []

    def native(argv, **_kwargs):
        operations.append(argv[1])
        if argv[1] == 'compile':
            source = Path(argv[argv.index('--rules') + 1]).read_text()
            for pack in packs:
                assert f'cve = "{pack["cve"]}"' in source
                for record in pack['records']:
                    assert f'rule {record["record_id"]}' in source
            assert source.count('rule VI_') == record_count
            Path(argv[argv.index('--output') +
                      1]).write_bytes(b'test compilation')
            return SimpleNamespace(returncode=0, stdout='', stderr='')
        if argv[1] == 'verify':
            return SimpleNamespace(returncode=0,
                                   stdout=json.dumps({
                                       'engine': 'yara-x',
                                       'rules': record_count
                                   }),
                                   stderr='')
        raise AssertionError(argv)

    monkeypatch.setattr(production_db.subprocess, 'run', native)
    return scanner, operations


def _rehash_database(output):
    (output / 'SHA256SUMS').write_text(''.join(
        f'{sha256_file(output / name)}  {name}\n'
        for name in sorted(production_db.ARTIFACTS)))


def test_git_tree_release_assembles_all_production_records(
        tmp_path, monkeypatch):
    scanner, operations = _scanner_stub(tmp_path, monkeypatch)
    output = tmp_path / 'database'
    result = production_db.assemble_git_tree(ROOT / 'signatures', output,
                                             scanner)
    catalog, packs = _snapshot()
    expected_records = [(pack['cve'], record['record_id'])
                        for pack in packs
                        for record in pack['records']
                        if record['channel'] == 'production']
    assert result['source_cve_count'] == len(catalog)
    assert result['cve_count'] == len({cve for cve, _ in expected_records})
    assert result['record_count'] == len(expected_records)
    assert operations == ['compile', 'verify']

    index = json.loads((output / 'index.json').read_text())
    assert index['source_cves'] == catalog
    assert index['excluded_from_channel_cves'] == sorted(
        set(catalog) - {cve for cve, _ in expected_records})
    assert index['record_count'] == len(expected_records)
    assert index['pattern_count'] == sum(
        len(record['rules']) + len(record.get('fixed_rules', []))
        for pack in packs
        for record in pack['records']
        if record['channel'] == 'production')
    assert {(entry['cve'], entry['record_id']) for entry in index['entries']
           } == set(expected_records)
    assert production_db.verify_release(
        output)['cve_count'] == index['cve_count']
    assert {file.name for file in output.iterdir()
           } == {'database.yar', 'database.yarc', 'index.json', 'SHA256SUMS'}


def test_database_index_rejects_wrong_count_after_rehash(tmp_path, monkeypatch):
    scanner, _operations = _scanner_stub(tmp_path, monkeypatch)
    output = tmp_path / 'database'
    production_db.assemble_git_tree(ROOT / 'signatures', output, scanner)
    index_file = output / 'index.json'
    index = json.loads(index_file.read_text())
    index['pattern_count'] += 1
    production_db.write_json(index_file, index)
    _rehash_database(output)
    with pytest.raises(ReleaseRejected, match='accounting mismatch'):
        production_db.verify_release(output)
