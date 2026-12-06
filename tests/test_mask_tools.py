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
from pathlib import Path
from types import SimpleNamespace

import pytest

from factory.elf import ELF
from factory.patterns import Pattern
from tests.support import (AFFECTED_C, FIXED_C, GUARD_PATCH, UNRELATED_C,
                           compile_object, make_deb, make_static_library)
from tools import mask_miner
from tools.debian_corpus import (CorpusError, Snapshot, ar_entries, ar_members,
                                 compare_versions, extract_deb)
from tools.patch_map import (function_ranges, map_patch, parse_patch,
                             patched_function_names)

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


def test_extract_deb_unpacks_regular_files(tmp_path):
    deb = tmp_path / 'a.deb'
    deb.write_bytes(make_deb([('./usr/lib/libx.so.1', b'\x7fELFdata')]))
    assert set(ar_members(deb.read_bytes())) == {'debian-binary', 'data.tar.xz'}
    written = extract_deb(deb, tmp_path / 'out')
    assert [p.read_bytes() for p in written] == [b'\x7fELFdata']


def test_extract_deb_refuses_path_traversal(tmp_path):
    deb = tmp_path / 'evil.deb'
    deb.write_bytes(make_deb([('../escape', b'x')]))
    with pytest.raises(CorpusError, match='unsafe'):
        extract_deb(deb, tmp_path / 'out')
    assert not (tmp_path / 'escape').exists()


def _snapshot(tmp_path, monkeypatch, payload: bytes, claimed: str):
    snap = Snapshot(tmp_path / 'cache')
    listing = {'result': [{'architecture': 'amd64', 'hash': claimed}]}
    monkeypatch.setattr(snap, '_json', lambda path: listing)
    fetched = []

    def transfer(url, limit, output):
        fetched.append(url)
        output.write(payload)

    monkeypatch.setattr(snap, '_transfer', transfer)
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


def _stream(count: int, start: int = 0):
    """``count`` distinct one-byte-opcode-like instructions."""
    return [f'{(start + i) % 200 + 16:02X}' for i in range(count)]


def test_inserted_guard_anchors_on_both_sides_of_the_insertion_point():
    before = _stream(12)
    after = before[:6] + ['85 FF', '7E ??'] + before[6:]
    affected = _instructions(before)
    changed, isolated = mask_miner.changed_instruction_vas(
        affected, _instructions(after))
    assert changed == {affected[5].va, affected[6].va}
    assert isolated == changed  # six unchanged instructions on each side


def test_replaced_and_identical_code():
    affected = _instructions(_stream(10))
    replaced = _stream(10)
    replaced[5] = 'CC'
    changed, isolated = mask_miner.changed_instruction_vas(
        affected, _instructions(replaced))
    assert changed == isolated == {affected[5].va}
    assert mask_miner.changed_instruction_vas(
        affected, _instructions(_stream(10))) == (set(), set())


def test_scattered_differences_are_not_isolated_edits():
    # Register-allocation drift: tiny differences separated by one or two
    # unchanged instructions. They differ, but none has real surrounding context.
    before = _stream(20)
    after = list(before)
    for position in (3, 5, 8, 10, 13, 15):
        after[position] = 'CC'
    affected = _instructions(before)
    changed, isolated = mask_miner.changed_instruction_vas(
        affected, _instructions(after))
    assert len(changed) == 6 and isolated == set()


def _mine_pair(tmp_path, fixed_source=FIXED_C):
    affected = compile_object(tmp_path / 'a', 'process.c', AFFECTED_C)
    again = compile_object(tmp_path / 'a2', 'process.c', AFFECTED_C)
    fixed = compile_object(tmp_path / 'f', 'process.c', fixed_source)
    other = compile_object(tmp_path / 'u', 'other.c', UNRELATED_C)
    controls = ELF(other).executable_ranges()

    def fixed_streams_for(names):
        return mask_miner.function_streams(fixed, fixed, names)

    result = mask_miner.mine_library(
        affected,
        ELF(fixed).executable_ranges(), [ELF(again).executable_ranges()],
        controls,
        affected, [{
            'url': 'https://github.com/o/r/commit/' + 'b' * 40,
            'diff': GUARD_PATCH
        }],
        fixed_streams_for,
        limit=0)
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


def test_mine_refuses_to_run_without_a_fixed_build_to_control_against(
        tmp_path, monkeypatch):
    affected = compile_object(tmp_path / 'a', 'process.c', AFFECTED_C)
    renamed = tmp_path / 'libother.so.2'
    renamed.write_bytes(affected.read_bytes())

    class FakeSnapshot:

        def __init__(self, _cache):
            pass

        def binary_packages(self, *_):
            return []

        def versions(self, _source):
            return []

    monkeypatch.setattr(mask_miner, 'Snapshot', FakeSnapshot)
    monkeypatch.setattr(
        mask_miner, 'library_binaries', lambda _s, _src, version: [affected]
        if version == '1' else [renamed])
    monkeypatch.setattr(mask_miner, 'collect_controls',
                        lambda *_: mask_miner.ControlCorpus([], 0, []))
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


def test_static_library_members_keep_long_and_repeated_names():
    archive = make_static_library([('a.o', b'\x7fELF-a'),
                                   ('very_long_member_name.o', b'\x7fELF-b'),
                                   ('a.o', b'\x7fELF-c')])
    assert ar_entries(archive) == [('a.o', b'\x7fELF-a'),
                                   ('very_long_member_name.o', b'\x7fELF-b'),
                                   ('a.o', b'\x7fELF-c')]


def _elf_header(machine: int = 62, kind: int = 1, bits: int = 2) -> bytes:
    """The first 20 bytes of an ELF file plus padding."""
    return (b'\x7fELF' + bytes([bits, 1, 1]) + bytes(9) +
            kind.to_bytes(2, 'little') + machine.to_bytes(2, 'little') +
            bytes(8))


def test_archive_extraction_keeps_only_x86_64_relocatable_objects(tmp_path):
    ok = _elf_header()
    archive = tmp_path / 'libz.a'
    archive.write_bytes(
        make_static_library([('ok.o', ok), ('README', b'text'),
                             ('i386.o', _elf_header(machine=3, bits=1)),
                             ('shared.o', _elf_header(kind=3))]))
    members = mask_miner.extract_archive_objects(archive, tmp_path / 'objects')
    assert [name for name, _ in members] == ['ok.o']
    assert members[0][1].read_bytes() == ok


def test_patch_mapping_uses_function_names_when_objects_have_no_dwarf(tmp_path):
    obj = compile_object(tmp_path, 'process.c', AFFECTED_C, debug=False)
    mapping = map_patch(obj, GUARD_PATCH)
    assert [f.name for f in mapping.functions] == ['process']
    assert mapping.line_addresses == set()


def test_static_library_member_is_mined_against_its_fixed_counterpart(tmp_path):
    kwargs = {'debug': False}
    affected = compile_object(tmp_path / 'a', 'process.c', AFFECTED_C, **kwargs)
    earlier = compile_object(tmp_path / 'e', 'process.c', AFFECTED_C, **kwargs)
    fixed = compile_object(tmp_path / 'f', 'process.c', FIXED_C, **kwargs)
    other = compile_object(tmp_path / 'u', 'other.c', UNRELATED_C, **kwargs)
    diffs = [{'url': 'u', 'diff': GUARD_PATCH}]
    results = mask_miner.mine_archive_members([('process.o', affected),
                                               ('other.o', other)],
                                              [('process.o', fixed)],
                                              [[('process.o', earlier)]],
                                              ELF(other).executable_ranges(),
                                              diffs)
    assert [r['library'] for r in results] == ['process.o']
    mined = results[0]
    assert mined['form'] == 'static' and mined['candidates']
    fixed_regions = ELF(fixed).executable_ranges()
    for candidate in mined['candidates']:
        pattern = Pattern.from_hex(candidate['hex'])
        assert pattern.search(ELF(affected).executable_ranges())
        assert not pattern.search(fixed_regions)


def test_member_without_a_fixed_counterpart_is_reported_not_guessed(tmp_path):
    affected = compile_object(tmp_path / 'a',
                              'process.c',
                              AFFECTED_C,
                              debug=False)
    results = mask_miner.mine_archive_members([('process.o', affected)],
                                              [('renamed.o', affected)], [], [],
                                              [{
                                                  'url': 'u',
                                                  'diff': GUARD_PATCH
                                              }])
    assert results == [{
        'library': 'process.o',
        'reason': 'no fixed member with this name to control against'
    }]


def test_inlined_host_function_is_found_through_extra_names(tmp_path):
    obj = compile_object(tmp_path, 'process.c', AFFECTED_C, debug=False)
    patch = GUARD_PATCH.replace('process(const int *p, int n)',
                                'inlined_helper(void)')
    assert map_patch(obj, patch).functions == []
    mapped = map_patch(obj, patch, frozenset({'process'}))
    assert [f.name for f in mapped.functions] == ['process']


def test_candidate_limit_keeps_the_best_and_reports_truncation(tmp_path):
    full, affected, fixed, controls = _mine_pair(tmp_path)
    assert len(full['candidates']) > 1 and 'candidates_truncated' not in full

    def fixed_streams_for(names):
        return mask_miner.function_streams(fixed, fixed, names)

    limited = mask_miner.mine_library(affected,
                                      ELF(fixed).executable_ranges(),
                                      [ELF(affected).executable_ranges()],
                                      controls,
                                      affected, [{
                                          'url': 'u',
                                          'diff': GUARD_PATCH
                                      }],
                                      fixed_streams_for,
                                      limit=1)
    assert len(limited['candidates']) == 1
    assert limited['candidates_truncated'] is True
    assert limited['candidates'][0]['hex'] == full['candidates'][0]['hex']


def test_collected_regions_find_exactly_what_the_parts_contain(monkeypatch):
    parts = [(0, b'aaaa' + bytes.fromhex('90919293') + b'bbbb'),
             (100, b'cccc' + bytes.fromhex('A0A1A2A3'))]
    monkeypatch.setattr(mask_miner, '_regions', lambda i: [parts[i]])
    merged = mask_miner._all_regions([0, 1])
    assert merged == parts
    for hex_text in ('90 91 92 93', 'A0 A1 A2 A3', '90 ?? 92 ??'):
        assert Pattern.from_hex(hex_text).search(merged)
    assert not Pattern.from_hex('FF FE FD FC').search(merged)
    assert not Pattern.from_hex('62 62 62 62 63 63 63 63').search(merged)


def test_coverage_cannot_match_across_object_boundaries():
    body = bytes(range(32))
    candidate = {'hex': body.hex(' ')}
    split = [(0, body[:16]), (0, body[16:])]
    complete = [(0, body)]
    selected, uncovered = mask_miner.select_cover([candidate], {
        'split': split,
        'complete': complete
    })
    assert [item['covers'] for item in selected] == [['complete']]
    assert uncovered == ['split']
    assert mask_miner._all_regions([]) == []


def test_control_corpus_skips_sources_without_published_versions(tmp_path):

    class Snap:

        def versions(self, source):
            return []

    controls = mask_miner.collect_controls(Snap(), 'zlib')
    assert controls.regions == [] and controls.files == 0
    assert {row['source'] for row in controls.failures
           } == (set(mask_miner.CONTROL_SOURCES) - {'zlib'})


def test_fixed_form_candidates_are_found_in_the_fixed_code_only(tmp_path):
    result, affected, fixed, controls = _mine_pair(tmp_path)
    assert result['fixed_candidates'], 'the added guard must give a fixed form'
    affected_regions = ELF(affected).executable_ranges()
    fixed_regions = ELF(fixed).executable_ranges()
    for candidate in result['fixed_candidates']:
        pattern = Pattern.from_hex(candidate['hex'])
        assert pattern.search(fixed_regions)
        assert not pattern.search(affected_regions)
        assert not pattern.search(controls)
        assert len(pattern.data) >= 28 and pattern.fixed >= 24


def _build_variants(tmp_path, levels):
    """Affected and fixed objects compiled at several optimization levels."""
    variants = {}
    for level in levels:
        affected = compile_object(tmp_path / f'a{level}',
                                  'process.c',
                                  AFFECTED_C,
                                  debug=False,
                                  optimize=level)
        fixed = compile_object(tmp_path / f'f{level}',
                               'process.c',
                               FIXED_C,
                               debug=False,
                               optimize=level)
        variants[level] = (affected, fixed)
    return variants


def test_patterns_are_selected_to_cover_every_compiler_variant(tmp_path):
    variants = _build_variants(tmp_path, ['-O1', '-O2', '-Os', '-O3'])
    other = compile_object(tmp_path / 'u', 'other.c', UNRELATED_C, debug=False)
    controls = ELF(other).executable_ranges()
    candidates = []
    for level, (affected, fixed) in variants.items():
        found = mask_miner.mine_library(
            affected,
            ELF(fixed).executable_ranges(), [],
            controls,
            affected, [{
                'url': 'u',
                'diff': GUARD_PATCH
            }],
            lambda names, _f=fixed: mask_miner.function_streams(_f, _f, names),
            limit=0)
        assert found['candidates'], f'{level} must have candidates'
        candidates += found['candidates']
    regions = {
        level: ELF(affected).executable_ranges()
        for level, (affected, _) in variants.items()
    }
    selected, uncovered = mask_miner.select_cover(candidates, regions)
    assert uncovered == []
    assert selected and len(selected) <= len(variants)
    assert set().union(
        *(set(item['covers']) for item in selected)) == set(regions)
    # Greedy: the first pick covers at least as many builds as any later one.
    sizes = [len(item['covers']) for item in selected]
    assert sizes == sorted(sizes, reverse=True)


def test_builds_no_candidate_matches_are_reported_not_hidden():
    regions = {'a': [(0, bytes(range(40)))], 'b': [(0, bytes(range(100, 140)))]}
    candidate = {'hex': ' '.join(f'{b:02X}' for b in range(40))}
    selected, uncovered = mask_miner.select_cover([candidate], regions)
    assert [item['covers'] for item in selected] == [['a']]
    assert uncovered == ['b']


def test_mine_builds_combines_the_seeds_per_code_form(monkeypatch, tmp_path):
    shared = ' '.join(f'{b:02X}' for b in range(40))
    static = ' '.join(f'{b:02X}' for b in range(100, 140))

    control = mask_miner.ControlCorpus([], 0, [])
    calls = []

    def fake_mine(job, _cache, *, snap, controls):
        assert controls is control
        calls.append(snap)
        version = job['affected']
        libs = [{'library': 'libx.so', 'candidates': [{'hex': shared}]}]
        if version == 'v1':
            libs.append({
                'library': 'x.o',
                'form': 'static',
                'candidates': [{
                    'hex': static
                }]
            })
        return {
            'cve': job['cve'],
            'source': 'x',
            'fixed_version': 'f',
            'fix_references': [],
            'libraries': libs
        }

    def fake_regions(_snap, _source, version):
        return {
            'shared': [(0, bytes(range(40)))],
            'static': [(0, bytes(range(100, 140)))] if version == 'v1' else []
        }

    monkeypatch.setattr(mask_miner, 'collect_controls', lambda *_: control)
    monkeypatch.setattr(mask_miner, 'mine', fake_mine)
    monkeypatch.setattr(mask_miner, 'build_regions', fake_regions)
    monkeypatch.setattr(mask_miner, 'Snapshot', lambda _cache: object())
    report = mask_miner.mine_builds(
        {
            'cve': 'CVE-2099-0001',
            'source': 'x',
            'fixed': 'f',
            'affected_builds': ['v1', 'v2']
        }, tmp_path)
    shared_cover = report['coverage']['shared']
    assert shared_cover['builds'] == ['v1', 'v2'
                                     ] and shared_cover['uncovered'] == []
    assert [item['covers'] for item in shared_cover['selected']
           ] == [['v1', 'v2']]
    static_cover = report['coverage']['static']
    assert static_cover['builds'] == ['v1']  # v2 has no static library at all
    assert report['status'] == 'CANDIDATES'
    assert len(calls) == 2 and calls[0] is calls[1]


def test_corrupt_ar_is_not_silently_accepted(tmp_path):
    good = make_static_library([('a.o', b'x')])
    for corrupt in (good[:-1], good + b'broken'):
        with pytest.raises(CorpusError):
            ar_entries(corrupt)


def test_required_archive_corruption_is_not_a_clean_control(tmp_path):
    (tmp_path / 'broken.a').write_bytes(b'!<arch>\ntruncated')

    class Snap:
        cache = tmp_path / 'cache'

        def binary_packages(self, *_):
            return [('libx-dev', '1.0-1+b1')]

        def unpack(self, name, version):
            assert (name, version) == ('libx-dev', '1.0-1+b1')
            return tmp_path

    with pytest.raises(CorpusError, match='broken.a'):
        mask_miner.archive_objects(Snap(), 'x', '1.0-1')
    failures = []
    assert mask_miner.archive_objects(Snap(), 'x', '1.0-1',
                                      failures=failures) == []
    assert len(failures) == 1 and 'broken.a' in failures[0]['archive']


def test_separate_debug_file_preserves_function_addresses(tmp_path):
    obj = compile_object(tmp_path, 'process.c', AFFECTED_C)
    binary = tmp_path / 'libfixture.so'
    debug = tmp_path / 'libfixture.debug'
    subprocess.run(
        ['cc', '-shared', str(obj), '-o',
         str(binary)], check=True, timeout=30)
    subprocess.run(
        ['objcopy', '--only-keep-debug',
         str(binary), str(debug)],
        check=True,
        timeout=30)

    def process_range(path):
        return [(f.start, f.end)
                for f in function_ranges(path)
                if f.name == 'process']

    assert process_range(binary)
    assert process_range(debug) == process_range(binary)


def test_data_only_object_does_not_invalidate_archive(tmp_path):
    obj = compile_object(tmp_path, 'data.c', 'int data_only = 42;')
    assert mask_miner._all_regions([obj]) == []


def test_truncated_shared_elf_is_not_silently_discarded(tmp_path):
    (tmp_path / 'libbroken.so').write_bytes(b'\x7fELF')
    with pytest.raises(CorpusError, match='truncated ELF'):
        mask_miner.shared_objects(tmp_path)


def test_ubuntu_package_cli_selects_snapshot_corpus(tmp_path, monkeypatch):
    from tools import ubuntu_corpus

    stamp = '20240920T120000Z'
    calls = []

    def snapshot(cache, series, timestamps, sources):
        calls.append((cache, series, timestamps, sources))
        return object()

    def mine_builds(job, cache):
        mask_miner._corpus(job, cache, job['source'])
        return {'cve': job['cve'], 'status': 'CANDIDATES'}

    monkeypatch.setattr(ubuntu_corpus, 'UbuntuSnapshot', snapshot)
    monkeypatch.setattr(mask_miner, 'mine_builds', mine_builds)
    cache = tmp_path / 'cache'
    output = tmp_path / 'report.json'
    assert mask_miner.main([
        '--cve', 'CVE-2024-45490', '--source', 'expat', '--affected', '2.6.1-2',
        '--fixed', '2.6.1-2ubuntu0.1', '--ubuntu-series', 'noble',
        '--ubuntu-snapshot', stamp, '--cache',
        str(cache), '--output',
        str(output)
    ]) == 0
    assert calls == [(cache, 'noble', [stamp],
                      {*mask_miner.CONTROL_SOURCES, 'expat'})]
    assert json.loads(output.read_text())['status'] == 'CANDIDATES'
