"""The factory stops instead of mining from incomplete or unsafe inputs."""

from types import SimpleNamespace

import pytest

from tools import mask_miner, source_build
from tools.debian_corpus import CorpusError


def test_build_log_replaces_a_link_left_by_the_build(tmp_path):
    victim = tmp_path / 'victim'
    victim.write_text('keep')
    log = tmp_path / 'build.log'
    log.symlink_to(victim)
    source_build.write_log(log, b'output')
    assert victim.read_text() == 'keep'
    assert not log.is_symlink() and log.read_bytes() == b'output'


def test_a_fix_is_not_mined_from_part_of_its_commits(monkeypatch):
    urls = [f'https://github.com/o/r/commit/{c * 40}' for c in 'ab']
    monkeypatch.setattr(mask_miner, '_reference_urls', lambda _cve: urls)
    monkeypatch.setattr(
        mask_miner.subprocess, 'run', lambda command, **_: SimpleNamespace(
            returncode=int(command[-1].endswith('b' * 40)), stdout='diff'))
    with pytest.raises(CorpusError, match='b' * 40):
        mask_miner.fix_diffs('CVE-2099-0001')


def test_an_affected_build_without_code_stops_the_job(tmp_path, monkeypatch):
    monkeypatch.setattr(mask_miner, 'Snapshot', lambda _cache: object())
    monkeypatch.setattr(mask_miner, 'collect_controls',
                        lambda *_: mask_miner.ControlCorpus([], 0, []))
    monkeypatch.setattr(mask_miner, 'mine', lambda *_a, **_k: {})
    monkeypatch.setattr(
        mask_miner, 'build_regions', lambda _s, _source, version: {
            'shared': [(0, b'code')] if version == 'v1' else [],
            'static': []
        })
    job = {
        'cve': 'CVE-2099-0001',
        'source': 'x',
        'fixed': 'f',
        'affected_builds': ['v1', 'v2']
    }
    with pytest.raises(CorpusError, match='v2'):
        mask_miner.mine_builds(job, tmp_path)
