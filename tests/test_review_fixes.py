"""Regression tests for defects found in the project review."""
from __future__ import annotations

import json
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from factory import batch, pipeline
from factory.patterns import Pattern
from factory.yara_engine import YaraXUnavailable

DUPLICATE_TEXT_ASM = """
.section .text.dup,"axG",@progbits,g1,comdat
.globl f1
.type f1,@function
f1:
    pushq %rbp
    movq %rsp, %rbp
    movl $0x11223344, %eax
    popq %rbp
    ret
.size f1, .-f1
.section .text.dup,"axG",@progbits,g2,comdat
.globl f2
.type f2,@function
f2:
    pushq %rbp
    movq %rsp, %rbp
    movl $0x55667788, %eax
    popq %rbp
    ret
.size f2, .-f2
"""


def _cross_object(tmp_path, source: str, name: str):
    clang = shutil.which('clang')
    if not clang:
        pytest.skip('clang is not installed')
    src = tmp_path / f'{name}.s'
    src.write_text(source)
    out = tmp_path / f'{name}.o'
    proc = subprocess.run([
        clang, '--target=x86_64-linux-gnu', '-c', '-x', 'assembler',
        str(src), '-o',
        str(out)
    ],
                          capture_output=True,
                          text=True,
                          check=False)
    if proc.returncode:
        pytest.skip('clang cannot target x86_64 ELF: ' + proc.stderr[:200])
    return out


def test_duplicate_executable_section_names_are_accepted(tmp_path):
    from factory.elf import ELF
    elf = ELF(_cross_object(tmp_path, DUPLICATE_TEXT_ASM, 'dup'))
    names = sorted(n for n in elf.sections if n.startswith('.text.dup'))
    assert len(names) == 2 and names[0] == '.text.dup'
    assert names[1].startswith('.text.dup#')
    # Both bodies stay addressable (and decodable) despite the shared name.
    from factory.disasm import disassemble
    immediates = {bytes(i.raw) for i in disassemble(elf.path)}
    assert bytes.fromhex('b844332211') in immediates
    assert bytes.fromhex('b888776655') in immediates


def test_sample_regions_are_computed_once():
    calls = []

    class FakeElf:

        def executable_ranges(self):
            calls.append(1)
            return [(0, b'\x90' * 8)]

    sample = pipeline.Sample('s', None, 'affected', 'train', 'v', 't', 'o', {},
                             FakeElf())
    assert sample.regions is sample.regions
    assert len(calls) == 1


def test_pattern_derived_values_are_stable_and_cached():
    pattern = Pattern.from_hex('48 83 EC ?? 89 7C 24 0C')
    assert pattern.to_hex() == '48 83 EC ?? 89 7C 24 0C'
    assert pattern.fixed == 7
    assert pattern.atom() == (4, bytes.fromhex('897C240C'))
    assert pattern.atom() is pattern.atom()


def _row(ident, label, split):
    return {'id': ident, 'label': label, 'split': split, 'path': 'x.o'}


def _manifest(tmp_path, rows, builds=None):
    path = tmp_path / 'm.json'
    data = {'schema_version': 1, 'cve': 'CVE-2099-0001', 'samples': rows}
    if builds is not None:
        data['builds'] = builds
    path.write_text(json.dumps(data))
    return path


@pytest.mark.parametrize('rows,message', [
    ([
        _row('a', 'affected', 'train'), {
            **_row('b', 'fixed', 'train'), 'label': 'bogus'
        }
    ], 'unknown label'),
    ([
        _row('a', 'affected', 'train'), {
            **_row('b', 'fixed', 'train'), 'split': 'nope'
        }
    ], 'unknown split'),
    ([_row('a', 'affected', 'train'),
      _row('a', 'fixed', 'train')], 'duplicate sample id'),
    ([_row('a', 'affected', 'train'),
      _row('b', 'fixed', 'dev')], 'train fixed'),
    ([_row('a', 'affected', 'train'), {
        'id': 'b',
        'split': 'train'
    }], 'unknown label'),
])
def test_manifest_rows_are_validated_before_any_build_runs(
        tmp_path, rows, message):
    marker = tmp_path / 'build-ran'
    builds = [{
        'name': 'job',
        'source': {
            'path': 'missing.tar'
        },
        'commands': [['touch', str(marker)]]
    }]
    manifest = _manifest(tmp_path, rows, builds)
    with pytest.raises(ValueError, match=message):
        pipeline.load_manifest(manifest, tmp_path / 'out')
    assert not marker.exists()
    assert not (tmp_path / 'out' / 'work').exists() or not list(
        (tmp_path / 'out' / 'work').glob('build-*'))


def test_unnamed_build_jobs_get_their_index_as_name():
    spec = {'builds': [{'source': {}}, {'name': 7}, {'name': 'x'}, 'junk']}
    pipeline._normalize_build_names(spec)
    assert [j.get('name') for j in spec['builds'][:3]] == ['0', '7', 'x']


def test_no_signature_is_not_reported_as_a_build_failure(tmp_path, monkeypatch):
    catalog = tmp_path / 'catalog'
    catalog.mkdir()
    (catalog / 'CVE-2099-0001.json').write_text(
        json.dumps({
            'schema_version': 1,
            'cve': 'CVE-2099-0001'
        }))

    def fake_run(_manifest, target, **_kwargs):
        target.mkdir(parents=True)
        (target / 'report.json').write_text('{}')
        return {
            'status': 'NO_SIGNATURE',
            'yara_x_validation': {
                'status': 'NO_PATTERNS'
            },
            'metrics': {}
        }

    monkeypatch.setattr(batch, 'run', fake_run)
    report = batch.batch_run(catalog, tmp_path / 'out', compile_native=False)
    entry = report['entries'][0]
    assert entry['status'] == 'NO_SIGNATURE'
    assert entry['selected_rules'] == 0
    assert 'error' not in entry


def test_unexpected_exception_blocks_only_that_cve(tmp_path, monkeypatch):
    catalog = tmp_path / 'catalog'
    catalog.mkdir()
    for ident in ('CVE-2099-0001', 'CVE-2099-0002'):
        (catalog / f'{ident}.json').write_text(
            json.dumps({
                'schema_version': 1,
                'cve': ident
            }))

    def fake_run(manifest, target, **_kwargs):
        if manifest.stem == 'CVE-2099-0001':
            raise KeyError('third-party parser failure')
        target.mkdir(parents=True)
        (target / 'report.json').write_text('{}')
        return {
            'status': 'NO_SIGNATURE',
            'yara_x_validation': {
                'status': 'NO_PATTERNS'
            },
            'metrics': {}
        }

    def exploding_run(manifest, target, **kwargs):
        if manifest.stem == 'CVE-2099-0001':
            raise ArithmeticError('unexpected')
        return fake_run(manifest, target, **kwargs)

    monkeypatch.setattr(batch, 'run', exploding_run)
    report = batch.batch_run(catalog, tmp_path / 'out', compile_native=False)
    statuses = {e['cve']: e['status'] for e in report['entries']}
    assert statuses == {
        'CVE-2099-0001': 'BLOCKED_BUILD_OR_ANALYSIS',
        'CVE-2099-0002': 'NO_SIGNATURE'
    }
    assert (tmp_path / 'out' / 'batch-status.partial.json').is_file()


def test_missing_yara_x_binding_is_reported_as_not_installed(monkeypatch):

    def unavailable(_source):
        raise YaraXUnavailable('YARA-X is required: build it')

    monkeypatch.setattr(pipeline.YaraXScanner, 'compile', unavailable)
    result = pipeline.validate_yara_x('CVE-2099-12345',
                                      [Pattern.from_hex('48 83 EC 28')], [])
    assert result['status'] == 'NOT_INSTALLED'


def test_unrelated_compile_error_mentioning_required_is_not_misclassified(
        monkeypatch):

    def broken(_source):
        raise RuntimeError('syntax error: identifier required here')

    monkeypatch.setattr(pipeline.YaraXScanner, 'compile', broken)
    result = pipeline.validate_yara_x('CVE-2099-12345',
                                      [Pattern.from_hex('48 83 EC 28')], [])
    assert result['status'] == 'COMPILATION_FAILED'


def test_reference_results_are_reused_not_recomputed(monkeypatch):

    class FakeScanner:

        def scan(self, _path):
            return {'matches': [{'pattern': '$v0', 'file_offset': 5}]}

    monkeypatch.setattr(pipeline.YaraXScanner, 'compile',
                        lambda _source: FakeScanner())
    monkeypatch.setattr(pipeline, 'scan_patterns',
                        lambda *_: pytest.fail('recomputed'))
    sample = SimpleNamespace(id='s', path='unused')
    result = pipeline.validate_yara_x(
        'CVE-2099-12345', [Pattern.from_hex('48 83 EC 28')], [sample],
        reference={'s': [{
            'rule': 0,
            'file_offset': 5
        }]})
    assert result['status'] == 'PASS'


def test_instruction_cap_is_reported(monkeypatch):
    from factory import disasm
    monkeypatch.setattr(disasm, 'disassemble', lambda *_: [])
    sample = SimpleNamespace(id='a',
                             split='train',
                             label='affected',
                             path='unused',
                             regions=[])
    _, stats = pipeline.select([sample], {'max_instructions': 1}, None)
    assert 'instruction_truncated' not in stats
    monkeypatch.setattr(disasm, 'disassemble', lambda *_: [object()])
    monkeypatch.setattr(pipeline, 'normalized_windows', lambda *_: iter(()))
    _, stats = pipeline.select([sample], {'max_instructions': 1}, None)
    assert stats['instruction_truncated'] == ['a']


def test_relative_glob_is_anchored_at_manifest_directory(tmp_path, monkeypatch):
    root = tmp_path / 'root'
    root.mkdir()
    (root / 'lib.o').write_bytes(b'x')
    monkeypatch.chdir(tmp_path)
    found = pipeline.acquire({'glob': 'lib.*'}, root, tmp_path)
    assert found == (root / 'lib.o').resolve()


def test_url_download_digest_is_not_recomputed_for_cached_file(
        tmp_path, monkeypatch):
    import hashlib
    payload = b'archive'
    digest = hashlib.sha256(payload).hexdigest()
    url = 'https://example.invalid/a.bin'
    cached = tmp_path / ('download-' +
                         hashlib.sha256(url.encode()).hexdigest()[:16])
    cached.write_bytes(payload)
    calls = []
    real = pipeline.sha256

    def counting(path):
        calls.append(path)
        return real(path)

    monkeypatch.setattr(pipeline, 'sha256', counting)
    got = pipeline.acquire({'url': url, 'sha256': digest}, tmp_path, tmp_path)
    assert got == cached.resolve()
    assert len(calls) == 1
