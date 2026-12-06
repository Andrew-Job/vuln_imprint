"""Cache correctness of the snapshot.debian.org client."""
from __future__ import annotations

import hashlib
import io
import json
import os
import time
from pathlib import Path

import pytest

from tests.support import make_deb
from tools import debian_corpus
from tools.debian_corpus import Snapshot


def _api_file(snap: Snapshot) -> Path:
    return next((snap.cache / 'api').glob('*.json'))


def test_truncated_api_cache_entry_is_refetched(tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    monkeypatch.setattr(snap, '_fetch', lambda url, limit: json.dumps({
        'result': [1]
    }).encode())
    assert snap._json('/mr/x') == {'result': [1]}
    _api_file(snap).write_text('{"result": [1')  # interrupted earlier write
    assert snap._json('/mr/x') == {'result': [1]}
    json.loads(_api_file(snap).read_text())  # healed, valid again


def test_source_and_binary_package_listings_expire(tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    calls = []

    def fetch(url, limit):
        calls.append(url)
        return json.dumps({
            'result': [{
                'version': '1.0-1',
                'name': 'zlib'
            }]
        }).encode()

    monkeypatch.setattr(snap, '_fetch', fetch)
    snap.versions('zlib')
    snap.versions('zlib')
    assert len(calls) == 1  # fresh listing is served from the cache
    old = time.time() - 2 * debian_corpus.LISTING_MAX_AGE
    for entry in (snap.cache / 'api').glob('*.json'):
        os.utime(entry, (old, old))
    snap.versions('zlib')
    assert len(calls) == 2  # a new upload becomes visible after the max age
    snap.binary_packages('zlib', '1.0-1')
    for entry in (snap.cache / 'api').glob('*.json'):
        os.utime(entry, (old, old))
    snap.binary_packages('zlib', '1.0-1')
    assert len(calls) == 4  # new binary-only rebuilds can appear


def test_failed_download_leaves_no_partial_package(tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    digest = hashlib.sha1(b'x', usedforsecurity=False).hexdigest()
    monkeypatch.setattr(
        snap, '_json', lambda path, *args:
        {'result': [{
            'architecture': 'amd64',
            'hash': digest
        }]})
    monkeypatch.setattr(snap, '_transfer',
                        lambda url, limit, output: output.write(b'x'))

    def replace_fails(*_args):
        raise OSError('disk full')

    monkeypatch.setattr(debian_corpus.os, 'replace', replace_fails)
    with pytest.raises(OSError):
        snap.deb('libx1', '1.0-1')
    assert list((tmp_path / 'debs').glob('*')) == []


def _snapshot_with_deb(tmp_path, monkeypatch, payload: bytes):
    snap = Snapshot(tmp_path)
    digest = hashlib.sha1(payload, usedforsecurity=False).hexdigest()
    monkeypatch.setattr(
        snap, '_json', lambda path, *args:
        {'result': [{
            'architecture': 'amd64',
            'hash': digest
        }]})
    monkeypatch.setattr(snap, '_transfer',
                        lambda url, limit, output: output.write(payload))
    return snap


def test_unpacked_tree_is_rebuilt_when_it_does_not_match_the_package(
        tmp_path, monkeypatch):
    payload = make_deb([('./usr/lib/libx.so.1', b'\x7fELFgood')])
    snap = _snapshot_with_deb(tmp_path, monkeypatch, payload)
    tree = snap.unpack('libx1', '1.0-1')
    library = tree / 'usr/lib/libx.so.1'
    assert library.read_bytes() == b'\x7fELFgood'
    library.write_bytes(b'tampered')  # modified after unpacking
    (tree / 'stray').write_text('left over')
    again = snap.unpack('libx1', '1.0-1')
    assert (again / 'usr/lib/libx.so.1').read_bytes() == b'\x7fELFgood'
    assert not (again / 'stray').exists()


def test_interrupted_unpack_is_not_mistaken_for_a_complete_tree(
        tmp_path, monkeypatch):
    payload = make_deb([('./usr/lib/libx.so.1', b'\x7fELFgood')])
    snap = _snapshot_with_deb(tmp_path, monkeypatch, payload)
    real = debian_corpus.extract_deb
    calls = []

    def flaky(deb, destination):
        calls.append(destination)
        real(deb, destination)
        if len(calls) == 1:
            raise OSError('interrupted')

    monkeypatch.setattr(debian_corpus, 'extract_deb', flaky)
    with pytest.raises(OSError):
        snap.unpack('libx1', '1.0-1')
    assert not any((tmp_path / 'trees').glob('*/.complete'))
    tree = snap.unpack('libx1', '1.0-1')
    assert (tree / 'usr/lib/libx.so.1').read_bytes() == b'\x7fELFgood'


class _Reply(io.BytesIO):
    """A response whose body ends early, as when a proxy drops the connection."""

    def __init__(self, body: bytes, declared: int):
        super().__init__(body)
        self.headers = {'Content-Length': str(declared)}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def test_truncated_download_is_retried_until_complete(tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    replies = iter([_Reply(b'abc', 6), _Reply(b'abcdef', 6)])
    monkeypatch.setattr(debian_corpus._OPENER, 'open',
                        lambda *_a, **_k: next(replies))
    assert snap._fetch(debian_corpus.SNAPSHOT + '/file/x', 1 << 20) == b'abcdef'


def test_download_that_stays_truncated_is_rejected(tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    monkeypatch.setattr(debian_corpus._OPENER, 'open',
                        lambda *_a, **_k: _Reply(b'abc', 6))
    with pytest.raises(debian_corpus.CorpusError, match='truncated'):
        snap._fetch(debian_corpus.SNAPSHOT + '/file/x', 1 << 20)


ID = 'ab' * 20


def test_debuginfo_is_fetched_by_build_id_verified_and_cached(
        tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    urls = []

    def transfer(url, limit, output):
        urls.append(url)
        output.write(b'debug bytes')

    monkeypatch.setattr(snap, '_transfer', transfer)
    monkeypatch.setattr(debian_corpus, 'elf_build_id', lambda _path: ID)
    path = snap.debuginfo(ID)
    assert path.read_bytes() == b'debug bytes'
    assert urls == [f'{debian_corpus.DEBUGINFOD}/buildid/{ID}/debuginfo']
    assert snap.debuginfo(ID) == path and len(urls) == 1  # served from cache


def test_debuginfo_with_another_build_id_is_rejected(tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    monkeypatch.setattr(snap, '_transfer',
                        lambda url, limit, output: output.write(b'other build'))
    monkeypatch.setattr(debian_corpus, 'elf_build_id', lambda _path: 'cd' * 20)
    with pytest.raises(debian_corpus.CorpusError, match='build ID mismatch'):
        snap.debuginfo(ID)
    assert not list((tmp_path / 'debuginfod').glob('*'))


def test_debuginfo_is_none_when_nothing_is_published(tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)

    def missing(url, limit, output):
        raise debian_corpus.ArtifactUnavailable('HTTP Error 404')

    monkeypatch.setattr(snap, '_transfer', missing)
    assert snap.debuginfo(ID) is None


def test_debuginfo_ignores_malformed_build_ids(tmp_path):
    assert Snapshot(tmp_path).debuginfo('../../etc/passwd') is None


def test_streamed_artifact_retries_without_publishing_partial_data(
        tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    replies = iter([_Reply(b'abc', 6), _Reply(b'abcdef', 6)])
    monkeypatch.setattr(debian_corpus._OPENER, 'open',
                        lambda *_a, **_k: next(replies))
    path = tmp_path / 'debs' / 'object.deb'

    def verify(candidate):
        assert not path.exists()
        assert candidate.read_bytes() == b'abcdef'

    snap._download(debian_corpus.SNAPSHOT + '/file/x', 6, path, verify)
    assert path.read_bytes() == b'abcdef'
    assert list(path.parent.iterdir()) == [path]


def test_http_client_error_is_not_retried(tmp_path, monkeypatch):
    import urllib.error

    calls = []

    def fail(url, **_kwargs):
        calls.append(url)
        raise urllib.error.HTTPError(url, 403, 'Forbidden', {}, None)

    monkeypatch.setattr(debian_corpus._OPENER, 'open', fail)
    with pytest.raises(debian_corpus.CorpusError, match='403'):
        Snapshot(tmp_path)._fetch(debian_corpus.SNAPSHOT + '/file/x', 10)
    assert len(calls) == 1


def test_https_downgrade_is_rejected():
    import urllib.error
    import urllib.request

    req = urllib.request.Request(debian_corpus.SNAPSHOT + '/file/x')
    with pytest.raises(urllib.error.HTTPError, match='non-HTTPS'):
        debian_corpus.HTTPSOnlyRedirect().redirect_request(
            req, None, 302, 'Found', {}, 'http://example.invalid/x')


def test_binary_only_rebuild_version_is_not_discarded(tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    monkeypatch.setattr(
        snap, '_json', lambda path, *args: {
            'result': [{
                'name': 'libx1',
                'version': '1.0-1+b1'
            }, {
                'name': 'libx1',
                'version': '1.0-1'
            }]
        })
    assert snap.binary_packages('x', '1.0-1') == [('libx1', '1.0-1'),
                                                  ('libx1', '1.0-1+b1')]


def test_ubuntu_source_versions_and_verified_packages(tmp_path, monkeypatch):
    from tools import ubuntu_corpus

    body = make_deb([('./usr/lib/libx.so.1', b'fixture')])
    digest = hashlib.sha256(body).hexdigest()
    stamp = '20240920T120000Z'
    root = f'{ubuntu_corpus.SNAPSHOT}/{stamp}'
    fields = {
        'Package': 'libx1',
        'Source': 'x (1.0-1ubuntu1)',
        'Version': '1.0-1ubuntu1+b1',
        'Architecture': 'amd64',
        'Filename': 'pool/main/x/x/libx1.deb',
        'Size': str(len(body)),
        'SHA256': digest
    }
    monkeypatch.setattr(ubuntu_corpus, '_apt_indexes',
                        lambda *_: iter([(root, fields), (root, fields)]))
    snap = ubuntu_corpus.UbuntuSnapshot(tmp_path, 'noble', [stamp], {'x'})
    assert snap.versions('x') == ['1.0-1ubuntu1']
    assert snap.binary_packages('x', '1.0-1ubuntu1') == [('libx1',
                                                          '1.0-1ubuntu1+b1')]
    with pytest.raises(debian_corpus.ArtifactUnavailable):
        snap.binary_packages('x', '2.0-1ubuntu1')
    calls = []

    def transfer(url, limit, output):
        calls.append(url)
        output.write(body)

    monkeypatch.setattr(snap, '_transfer', transfer)
    path = snap.deb('libx1', '1.0-1ubuntu1+b1')
    assert path.name == digest + '.deb'
    assert snap.deb('libx1', '1.0-1ubuntu1+b1') == path
    assert len(calls) == 1
    assert calls[0] == root + '/' + fields['Filename']
    tree = snap.unpack('libx1', '1.0-1ubuntu1+b1')
    assert (tree / 'usr/lib/libx.so.1').read_bytes() == b'fixture'
    path.write_bytes(b'damaged')
    monkeypatch.setattr(snap, '_transfer',
                        lambda url, limit, out: out.write(b'X' * len(body)))
    with pytest.raises(debian_corpus.CorpusError, match='SHA-256 mismatch'):
        snap.deb('libx1', '1.0-1ubuntu1+b1')
    assert not path.exists()


def test_ubuntu_rejects_conflicting_artifacts(tmp_path, monkeypatch):
    from tools import ubuntu_corpus

    stamp = '20240920T120000Z'
    root = f'{ubuntu_corpus.SNAPSHOT}/{stamp}'
    fields = {
        'Package': 'x',
        'Version': '1.0-1ubuntu1',
        'Architecture': 'amd64',
        'Filename': 'pool/main/x/x/x.deb',
        'Size': '100',
        'SHA256': 'a' * 64
    }
    monkeypatch.setattr(
        ubuntu_corpus, '_apt_indexes',
        lambda *_: iter([(root, fields), (root, {
            **fields, 'SHA256': 'b' * 64
        })]))
    with pytest.raises(debian_corpus.CorpusError, match='conflicting'):
        ubuntu_corpus.UbuntuSnapshot(tmp_path, 'noble', [stamp], {'x'})


def test_ubuntu_debug_symbols_use_the_matching_distribution(
        tmp_path, monkeypatch):
    from tools import ubuntu_corpus

    monkeypatch.setattr(ubuntu_corpus, '_apt_indexes', lambda *_: iter([]))
    snap = ubuntu_corpus.UbuntuSnapshot(tmp_path, 'noble', ['20240920T120000Z'],
                                        {'x'})
    urls = []

    def transfer(url, limit, output):
        urls.append(url)
        output.write(b'debug bytes')

    monkeypatch.setattr(snap, '_transfer', transfer)
    monkeypatch.setattr(debian_corpus, 'elf_build_id', lambda _path: ID)
    assert snap.debuginfo(ID).read_bytes() == b'debug bytes'
    assert urls == [f'{ubuntu_corpus.DEBUGINFOD}/buildid/{ID}/debuginfo']


def test_zstd_deb_extracts_only_regular_files(tmp_path):
    import subprocess

    package = tmp_path / 'package'
    (package / 'DEBIAN').mkdir(parents=True)
    (package / 'DEBIAN/control').write_text(
        'Package: vi-fixture\nVersion: 1.0-1\nArchitecture: amd64\n'
        'Maintainer: Test <test@example.invalid>\nDescription: fixture\n')
    library = package / 'usr/lib/libx.so.1'
    library.parent.mkdir(parents=True)
    library.write_bytes(b'ELF fixture')
    library.with_name('libx.so').symlink_to(library.name)
    deb = tmp_path / 'fixture.deb'
    subprocess.run(
        ['dpkg-deb', '--build', '-Zzstd',
         str(package), str(deb)], check=True)
    assert 'data.tar.zst' in debian_corpus.ar_members(deb.read_bytes())
    destination = tmp_path / 'out'
    paths = debian_corpus.extract_deb(deb, destination)
    assert paths == [destination / 'usr/lib/libx.so.1']
    assert paths[0].read_bytes() == b'ELF fixture'
