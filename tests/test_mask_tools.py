"""Tests for the Debian-binary mask research tooling.

Compiler-dependent tests build real x86-64 ELF objects (cross ``clang`` or
native ``gcc``). The project forbids skipped tests, so a missing compiler is a
failure, not a skip.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from factory.elf import ELF
from factory.patterns import Pattern
from tools import debian_corpus, mask_miner
from tools.debian_corpus import (CorpusError, Snapshot, ar_members,
                                 compare_versions, extract_deb)
from tools.patch_map import (map_patch, parse_patch, patched_function_names)

AFFECTED_C = """int process(const int *p, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += p[i] * 3 + (p[i] ^ 0x5a5a) - i;
    for (int i = 0; i < n; i++) s ^= (p[i] << 3) + 17 * i;
    return s + n * 1234567;
}
int helper(int x) { return x * 977 + (x >> 3) + 0x1357; }
"""
FIXED_C = AFFECTED_C.replace(
    "    int s = 0;\n",
    "    int s = 0;\n    if (n < 0 || n > 4096) return -1;\n", 1)
UNRELATED_C = """int other(const char *q, int m) {
    int h = 5381;
    for (int i = 0; i < m; i++) h = h * 33 + q[i] + (h >> 7) * 31 + 0x9e37;
    return h ^ (m * 40503) ^ (h << 11);
}
"""
GUARD_PATCH = """diff --git a/lib/process.c b/lib/process.c
--- a/lib/process.c
+++ b/lib/process.c
@@ -1,3 +1,4 @@ process(const int *p, int n) {
     int s = 0;
+    if (n < 0 || n > 4096) return -1;
     for (int i = 0; i < n; i++) s += p[i] * 3 + (p[i] ^ 0x5a5a) - i;
"""


def compile_object(directory: Path, filename: str, source: str) -> Path:
    """Compile *source* to an x86-64 ELF object with DWARF, or fail."""
    directory.mkdir(parents=True, exist_ok=True)
    src = directory / filename
    src.write_text(source)
    out = directory / (src.stem + '.o')
    errors = []
    for command in (['clang', '--target=x86_64-linux-gnu'], ['gcc']):
        proc = subprocess.run([
            *command, '-g', '-O2', '-fno-asynchronous-unwind-tables', '-c',
            str(src), '-o',
            str(out)
        ],
                              capture_output=True,
                              text=True,
                              check=False)
        if proc.returncode == 0 and out.read_bytes()[18:20] == b'\x3e\x00':
            return out
        errors.append(proc.stderr[:200])
    raise AssertionError(f'no x86-64 ELF compiler available: {errors}')


# --- Debian archive access -------------------------------------------------


@pytest.mark.parametrize('lower,higher', [
    ('2.8.4-1', '2.8.5-1'),
    ('2.8.4-1', '2.8.4-2'),
    ('8.23.0~rc2-1', '8.23.0-1'),
    ('1:1.2.13.dfsg-1+deb12u1', '1:1.3.dfsg+really1.3.2-4'),
    ('2.5.0-1+deb12u4', '2.5.0-1+deb12u5'),
    ('2.9.0-1', '1:0.1-1'),
    ('1.0-1', '1.0-1+b1'),
])
def test_version_order_follows_dpkg(lower, higher):
    assert compare_versions(lower, higher) < 0
    assert compare_versions(higher, lower) > 0
    assert compare_versions(lower, lower) == 0


def test_invalid_version_is_rejected():
    with pytest.raises(ValueError):
        compare_versions('1.0 -1', '1.0-1')


def _deb(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:xz') as tar:
        for name, payload in entries:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    members = [('debian-binary', b'2.0\n'), ('data.tar.xz', buffer.getvalue())]
    out = b'!<arch>\n'
    for name, payload in members:
        out += (f'{name}/'.ljust(16) + '0'.ljust(12) + '0'.ljust(6) +
                '0'.ljust(6) + '100644'.ljust(8) +
                str(len(payload)).ljust(10)).encode() + b'`\n' + payload
        out += b'\n' if len(payload) % 2 else b''
    return out


def test_extract_deb_unpacks_regular_files(tmp_path):
    deb = tmp_path / 'a.deb'
    deb.write_bytes(_deb([('./usr/lib/libx.so.1', b'\x7fELFdata')]))
    assert set(ar_members(deb.read_bytes())) == {'debian-binary', 'data.tar.xz'}
    written = extract_deb(deb, tmp_path / 'out')
    assert [p.read_bytes() for p in written] == [b'\x7fELFdata']


def test_extract_deb_refuses_path_traversal(tmp_path):
    deb = tmp_path / 'evil.deb'
    deb.write_bytes(_deb([('../escape', b'x')]))
    with pytest.raises(CorpusError, match='unsafe'):
        extract_deb(deb, tmp_path / 'out')
    assert not (tmp_path / 'escape').exists()


def _snapshot(tmp_path, monkeypatch, payload: bytes, claimed: str):
    snap = Snapshot(tmp_path / 'cache')
    listing = {'result': [{'architecture': 'amd64', 'hash': claimed}]}
    monkeypatch.setattr(snap, '_json', lambda path: listing)
    fetched = []

    def fetch(url, limit):
        fetched.append(url)
        return payload

    monkeypatch.setattr(snap, '_fetch', fetch)
    return snap, fetched


def test_snapshot_download_is_verified_and_cached(tmp_path, monkeypatch):
    payload = b'package bytes'
    digest = hashlib.sha1(payload, usedforsecurity=False).hexdigest()
    snap, fetched = _snapshot(tmp_path, monkeypatch, payload, digest)
    path = snap.deb('libx1', '1.0-1')
    assert path.read_bytes() == payload
    assert snap.deb('libx1', '1.0-1') == path
    assert len(fetched) == 1  # second call came from the verified cache


def test_snapshot_rejects_tampered_download(tmp_path, monkeypatch):
    snap, _ = _snapshot(tmp_path, monkeypatch, b'tampered', 'a' * 40)
    with pytest.raises(CorpusError, match='SHA-1 mismatch'):
        snap.deb('libx1', '1.0-1')
    assert not list((tmp_path / 'cache').rglob('*.deb'))


def test_snapshot_refuses_foreign_hosts(tmp_path):
    with pytest.raises(CorpusError, match='only snapshot.debian.org'):
        Snapshot(tmp_path)._fetch('https://example.invalid/x', 10)


# --- patch parsing and DWARF mapping ---------------------------------------


def test_parse_patch_keeps_only_code_and_anchors_pure_additions():
    text = """--- a/lib/uri.c
+++ b/lib/uri.c
@@ -10,2 +10,3 @@ f(void)
@@ -50,0 +51,2 @@ g(void)
--- a/tests/runtests.c
@@ -1,1 +1,1 @@ t(void)
--- a/docs/guide.c
@@ -1,1 +1,1 @@ d(void)
--- a/CMakeLists.txt
@@ -1,1 +1,1 @@
"""
    assert parse_patch(text) == {'lib/uri.c': [(10, 11), (50, 50)]}


def test_function_names_come_from_hunk_headers_not_keywords():
    text = """--- a/src/x.c
+++ b/src/x.c
@@ -5,2 +5,3 @@ storeAtts(XML_Parser parser, const ENCODING *enc,
@@ -9,2 +9,3 @@ if (broken(
@@ -20,2 +20,3 @@ static enum XML_Error
--- a/tests/t.c
@@ -1,1 +1,1 @@ test_only(void)
"""
    assert patched_function_names(text) == {'storeAtts', 'broken'}


def test_map_patch_resolves_patched_function_through_dwarf(tmp_path):
    obj = compile_object(tmp_path, 'process.c', AFFECTED_C)
    mapping = map_patch(obj, GUARD_PATCH)
    names = {f.name for f in mapping.functions}
    assert 'process' in names and 'helper' not in names
    assert mapping.function_names == ['process']
    assert mapping.line_addresses  # pre-image lines resolved to code
    assert mapping.unmatched_files == []


# --- mask mining -----------------------------------------------------------


def test_library_family_ignores_version_suffix():
    assert mask_miner.library_family(Path('libxml2.so.16.1.4')) == 'libxml2.so'
    assert (mask_miner.library_family(
        Path('libxml2.so.16.1.3')) == mask_miner.library_family(
            Path('libxml2.so.16.1.4')))


def test_fix_diffs_fetches_only_github_pull_and_commit_references(monkeypatch):
    refs = [{
        'url': 'https://github.com/o/r/pull/12'
    }, {
        'url': 'https://github.com/o/r/commit/' + 'a' * 40
    }, {
        'url': 'https://example.com/o/r/pull/9'
    }, {
        'url': 'https://github.com/o/r/pull/9/../../../../evil'
    }, {
        'url': 'https://nvd.nist.gov/vuln/detail/CVE-2099-1'
    }]

    class Reply(io.BytesIO):

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    monkeypatch.setattr(
        mask_miner._OPENER, 'open',
        lambda *_a, **_k: Reply(json.dumps({
            'references': refs
        }).encode()))
    monkeypatch.setenv('SSL_CERT_FILE', '/corp/bundle.pem')
    calls = []

    def run(command, **kwargs):
        if 'cvelistV5' in command[-1]:  # CVE record absent: OSV list only
            return SimpleNamespace(returncode=1, stdout='')
        calls.append((command[-1], kwargs['env']))
        return SimpleNamespace(returncode=0, stdout='diff --git a/x b/x\n')

    monkeypatch.setattr(mask_miner.subprocess, 'run', run)
    found = mask_miner.fix_diffs('CVE-2099-0001')
    assert [c[0] for c in calls
           ] == ['repos/o/r/pulls/12', 'repos/o/r/commits/' + 'a' * 40]
    assert len(found) == 2
    # A Python-oriented CA override must not leak into gh's trust store.
    assert all('SSL_CERT_FILE' not in env for _, env in calls)


def test_fix_diffs_falls_back_to_the_cve_record_when_osv_lacks_the_cve(
        monkeypatch):

    def osv_missing(*_a, **_k):
        raise mask_miner.urllib.error.HTTPError('u', 404, 'Not Found', {}, None)

    monkeypatch.setattr(mask_miner._OPENER, 'open', osv_missing)
    record = {
        'containers': {
            'cna': {
                'references': [{
                    'url': 'https://github.com/curl/curl/commit/' + 'c' * 40
                }, {
                    'url': 'https://curl.se/docs/CVE-2099-0005.html'
                }]
            }
        }
    }
    endpoints = []

    def run(command, **kwargs):
        endpoints.append(command[-1])
        if 'cvelistV5' in command[-1]:
            return SimpleNamespace(returncode=0, stdout=json.dumps(record))
        return SimpleNamespace(returncode=0, stdout='diff --git a/x b/x\n')

    monkeypatch.setattr(mask_miner.subprocess, 'run', run)
    found = mask_miner.fix_diffs('CVE-2099-0005')
    assert endpoints[0].endswith('cves/2099/0xxx/CVE-2099-0005.json')
    assert [d['url'] for d in found
           ] == ['https://github.com/curl/curl/commit/' + 'c' * 40]


def test_fix_diffs_rejects_malformed_cve_identifier():
    with pytest.raises(ValueError):
        mask_miner.fix_diffs('CVE-2099-1; rm -rf /')


def _instructions(encodings: list[str], start: int = 0x100):
    result, va = [], start
    for hex_text in encodings:
        pattern = Pattern.from_hex(hex_text)
        result.append(SimpleNamespace(va=va, normalized=pattern))
        va += len(pattern.data)
    return result


def test_inserted_guard_anchors_on_both_sides_of_the_insertion_point():
    before = ['55', '48 89 E5', '8B 45 FC', 'C3']
    after = ['55', '48 89 E5', '85 FF', '7E ??', '8B 45 FC', 'C3']
    affected = _instructions(before)
    changed = mask_miner.changed_instruction_vas(affected, _instructions(after))
    assert changed == {affected[1].va, affected[2].va}


def test_replaced_and_identical_code():
    affected = _instructions(['55', '48 01 D8', 'C3'])
    assert mask_miner.changed_instruction_vas(
        affected, _instructions(['55', '48 29 D8', 'C3'])) == {affected[1].va}
    assert mask_miner.changed_instruction_vas(
        affected, _instructions(['55', '48 01 D8', 'C3'])) == set()


def test_relocated_operands_are_not_reported_as_changes():
    # Same instruction, different (wildcarded) call displacement.
    left = _instructions(['E8 ?? ?? ?? ??', 'C3'])
    assert mask_miner.changed_instruction_vas(
        left, _instructions(['E8 ?? ?? ?? ??', 'C3'])) == set()


def _mine_pair(tmp_path, fixed_source=FIXED_C):
    affected = compile_object(tmp_path / 'a', 'process.c', AFFECTED_C)
    again = compile_object(tmp_path / 'a2', 'process.c', AFFECTED_C)
    fixed = compile_object(tmp_path / 'f', 'process.c', fixed_source)
    other = compile_object(tmp_path / 'u', 'other.c', UNRELATED_C)
    controls = ELF(other).executable_ranges()

    def fixed_streams_for(names):
        return mask_miner.function_streams(fixed, fixed, names)

    result = mask_miner.mine_library(
        affected, [fixed], [again], controls, affected, [{
            'url': 'https://github.com/o/r/commit/' + 'b' * 40,
            'diff': GUARD_PATCH
        }], fixed_streams_for)
    return result, affected, fixed, controls


def test_mining_returns_only_windows_covering_the_fix(tmp_path):
    result, affected, fixed, controls = _mine_pair(tmp_path)
    assert result['functions'] == ['process']
    assert result['unanchored_functions'] == []
    assert result['candidates'], 'guard patch must yield a candidate'
    fixed_regions = ELF(fixed).executable_ranges()
    affected_regions = ELF(affected).executable_ranges()
    for candidate in result['candidates']:
        pattern = Pattern.from_hex(candidate['hex'])
        assert candidate['changed_instructions'] >= 1
        assert candidate['other_affected_hits'] == 1
        assert pattern.search(affected_regions)
        assert not pattern.search(fixed_regions)
        assert not pattern.search(controls)
        assert len(pattern.data) >= 28 and pattern.fixed >= 24


def test_function_without_fixed_counterpart_yields_no_candidates(tmp_path):
    # The fixed build lacks the function entirely (e.g. fully inlined), so
    # there is nothing to anchor against: fail closed instead of guessing.
    result, *_ = _mine_pair(tmp_path,
                            fixed_source='int unrelated(void) { return 1; }\n')
    assert result['unanchored_functions'] == ['process']
    assert result['candidates'] == []


def test_mine_library_requires_an_anchor_source(tmp_path):
    obj = compile_object(tmp_path, 'process.c', AFFECTED_C)
    with pytest.raises(ValueError, match='fixed_streams_for'):
        mask_miner.mine_library(obj, [obj], [], [], obj, [])


def test_mine_refuses_to_run_without_a_fixed_build_to_control_against(
        tmp_path, monkeypatch):
    affected = compile_object(tmp_path / 'a', 'process.c', AFFECTED_C)
    renamed = tmp_path / 'libother.so.2'
    renamed.write_bytes(affected.read_bytes())

    class FakeSnapshot:

        def __init__(self, _cache):
            pass

    monkeypatch.setattr(mask_miner, 'Snapshot', FakeSnapshot)
    monkeypatch.setattr(
        mask_miner, 'library_binaries', lambda _s, _src, version: [affected]
        if version == '1' else [renamed])
    monkeypatch.setattr(mask_miner, 'control_libraries', lambda *_: [])
    monkeypatch.setattr(mask_miner, 'debug_for', lambda *_: affected)
    outcome = mask_miner.mine(
        {
            'cve': 'CVE-2099-0001',
            'source': 'x',
            'affected': '1',
            'fixed': '2',
            'diffs': [{
                'url': 'u',
                'diff': GUARD_PATCH
            }]
        }, tmp_path)
    # process.o and libother.so.2 are different families: no fixed counterpart.
    assert outcome['status'] == 'NONE'
    assert 'control against' in outcome['libraries'][0]['reason']
