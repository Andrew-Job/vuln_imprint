"""Offline DB integrity tests; these do not claim CVE detector correctness."""
import json

import pytest

from factory.hashing import sha256_file
from factory.signature_identity import new_record_id, record_sha256
from tools.production_db import (ReleaseRejected, verify_release,
                                 validate_source_pack)

CVE = 'CVE-2026-12345'
PLATFORM = {
    'os': 'linux',
    'format': 'ELF',
    'arch': 'x86-64',
    'bits': 64,
    'abi': 'sysv'
}


def _record(cve=CVE, *, channel='production', pattern=None):
    pattern = pattern or ' '.join(['90'] * 28)
    return {
        'record_id':
            new_record_id(cve),
        'channel':
            channel,
        'source_type':
            'manual',
        'platform':
            dict(PLATFORM),
        'rules': [{
            'id': 'p0',
            'hex': pattern,
            'length': len(pattern.split()),
            'fixed_bytes': sum('?' not in token for token in pattern.split())
        }],
    }


def _pack(cve=CVE, *, channel='production', pattern=None):
    return {
        'schema_version': 3,
        'cve': cve,
        'records': [_record(cve, channel=channel, pattern=pattern)]
    }


def test_only_test_and_production_channels_are_allowed(tmp_path):
    pack = _pack(channel='candidate')
    case = tmp_path / 'case'
    case.mkdir()
    (case / 'pack.json').write_text(json.dumps(pack))
    rulefile = case / 'rules-exec.yar'
    rulefile.write_text('')
    with pytest.raises(ReleaseRejected, match='test or production'):
        validate_source_pack(pack, rulefile, packfile=case / 'pack.json')


def dummy_db(path):
    """Create a metadata-only fixture that satisfies the DB integrity schema."""
    path.mkdir()
    record_data = _record(CVE)
    record = {
        'cve': CVE,
        'record_id': record_data['record_id'],
        'record_sha256': record_sha256(record_data),
        'channel': 'production',
        'platform': dict(PLATFORM),
        'pattern_count': 1,
        'pack_sha256': 'a' * 64,
        'rules_sha256': 'b' * 64,
    }
    index = {
        'schema_version': 3,
        'engine': {
            'name': 'yara-x-capi',
            'version': '1.23.0',
            'serialized_rules_format': 'yara-x'
        },
        'source_cves': [CVE],
        'excluded_from_channel_cves': [],
        'name': 'VulnImprint DB',
        'channel': 'production',
        'profile': {
            'os': 'linux',
            'format': 'ELF',
            'arch': 'x86-64',
            'bits': 64,
            'abi': 'sysv'
        },
        'record_count': 1,
        'pattern_count': 1,
        'cve_count': 1,
        'entries': [record],
    }
    (path / 'database.yarc').write_bytes(b'not actually compiled')
    (path / 'database.yar').write_text('rule fixture {}')
    (path / 'index.json').write_text(json.dumps(index))
    files = {p.name: sha256_file(p) for p in path.iterdir()}
    (path / 'SHA256SUMS').write_text(''.join(
        f'{digest}  {name}\n' for name, digest in sorted(files.items())))
    return path


def _rehash_db(database):
    files = ('database.yarc', 'database.yar', 'index.json')
    (database / 'SHA256SUMS').write_text(''.join(
        f'{sha256_file(database / name)}  {name}\n' for name in sorted(files)))


def test_production_index_rejects_test_record(tmp_path):
    database = dummy_db(tmp_path / 'db')
    index_path = database / 'index.json'
    index = json.loads(index_path.read_text())
    index['entries'][0]['channel'] = 'test'
    index_path.write_text(json.dumps(index))
    _rehash_db(database)
    with pytest.raises(ReleaseRejected, match='identity or channel'):
        verify_release(database)


def test_sha256sums_disagreement_rejected(tmp_path):
    database = dummy_db(tmp_path / 'db')
    (database /
     'SHA256SUMS').write_text('00' + (database / 'SHA256SUMS').read_text()[2:])
    with pytest.raises(ReleaseRejected, match='SHA256SUMS'):
        verify_release(database)


def test_forged_fixed_byte_strength_is_rejected(tmp_path):
    case = tmp_path / CVE
    case.mkdir()
    source = case / 'rules-exec.yar'
    source.write_text('rule dummy { condition: true }\n')
    fake_pattern = ' '.join(['??'] * 64)
    pack = _pack(pattern=fake_pattern)
    pack['records'][0]['rules'][0]['length'] = 64
    pack['records'][0]['rules'][0]['fixed_bytes'] = 64
    pack_path = case / 'pack.json'
    pack_path.write_text(json.dumps(pack))
    with pytest.raises(ReleaseRejected, match='length/fixed_bytes mismatch'):
        validate_source_pack(pack, source, packfile=pack_path)
    pack['records'][0]['rules'][0]['fixed_bytes'] = 0
    with pytest.raises(ReleaseRejected, match='weak pattern'):
        validate_source_pack(pack, source, packfile=pack_path)
