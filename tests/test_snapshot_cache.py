"""Cache correctness of the snapshot.debian.org client."""
from __future__ import annotations

import hashlib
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


def test_package_listing_expires_but_immutable_listings_do_not(
        tmp_path, monkeypatch):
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
    assert len(calls) == 3  # per-version listings never expire


def test_failed_download_leaves_no_partial_package(tmp_path, monkeypatch):
    snap = Snapshot(tmp_path)
    digest = hashlib.sha1(b'x', usedforsecurity=False).hexdigest()
    monkeypatch.setattr(
        snap, '_json',
        lambda path: {'result': [{
            'architecture': 'amd64',
            'hash': digest
        }]})
    monkeypatch.setattr(snap, '_fetch', lambda url, limit: b'x')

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
        snap, '_json',
        lambda path: {'result': [{
            'architecture': 'amd64',
            'hash': digest
        }]})
    monkeypatch.setattr(snap, '_fetch', lambda url, limit: payload)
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
