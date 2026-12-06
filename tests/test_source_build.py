"""Verify the source-build link and revision contracts with real toolchains."""
import os
import subprocess

from tools.source_build import check_host, host_link_command, revisions


def test_source_build_links_archive_members_in_both_executable_forms(tmp_path):
    source = tmp_path / 'component.c'
    source.write_text('int component_probe(void) { return 42; }\n')
    main = tmp_path / 'host.c'
    main.write_text('int main(void) { return 0; }\n')
    for position, flags in [('pic', '-fPIC'), ('pie', '-fPIE'),
                            ('nopie', '-fno-pie -fno-PIC')]:
        obj = tmp_path / f'{position}.o'
        archive = tmp_path / f'{position}.a'
        host = tmp_path / position
        subprocess.run([
            'cc', *flags.split(), '-O2', '-g', '-c',
            str(source), '-o',
            str(obj)
        ],
                       check=True,
                       timeout=30)
        subprocess.run(
            ['ar', 'rcs', str(archive), str(obj)], check=True, timeout=30)
        command = host_link_command(position, [str(archive)], [], str(main),
                                    str(host))
        subprocess.run(['/bin/sh', '-eu', '-c', command],
                       check=True,
                       env={
                           **os.environ, 'CC': 'cc',
                           'CFLAGS': '-O2 ' + flags
                       },
                       timeout=30)
        check_host(host, position)
        symbols = subprocess.check_output(['nm', str(host)],
                                          text=True,
                                          timeout=30)
        assert ' T component_probe\n' in symbols


def test_source_build_can_span_a_multi_commit_fix(tmp_path):

    def git(*args):
        return subprocess.check_output(
            ['git', '-C', str(tmp_path), *args], text=True, timeout=30).strip()

    git('init', '-q')
    git('config', 'user.name', 'Fixture')
    git('config', 'user.email', 'fixture@example.invalid')
    for label in ('affected', 'partial', 'fixed'):
        git('commit', '--allow-empty', '-qm', label)
        if label == 'affected':
            affected = git('rev-parse', 'HEAD')
        elif label == 'partial':
            partial = git('rev-parse', 'HEAD')
    fixed = git('rev-parse', 'HEAD')
    assert revisions(tmp_path, fixed) == (partial, fixed)
    assert revisions(tmp_path, fixed, affected) == (affected, fixed)


def test_a_crashed_build_is_retried_once_and_then_reported(monkeypatch):
    import pytest
    from tools import source_build

    calls = []

    def flaky(args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise subprocess.CalledProcessError(139, args)
        return b'built'

    monkeypatch.setattr(source_build, 'run', flaky)
    resets = []
    assert source_build.run_with_retry(
        ['x'], timeout=1, reset=lambda: resets.append(True)) == b'built'
    assert len(calls) == 2
    assert resets == [True]

    calls.clear()
    resets.clear()

    def wrapped_crash(args, **kwargs):
        calls.append(args)
        raise subprocess.CalledProcessError(
            2, args, stderr=b'qemu: uncaught target signal 11')

    monkeypatch.setattr(source_build, 'run', wrapped_crash)
    with pytest.raises(subprocess.CalledProcessError) as error:
        source_build.run_with_retry(['x'],
                                    timeout=1,
                                    reset=lambda: resets.append(True))
    assert len(calls) == 2 and resets == [True]
    assert error.value.returncode == 2
    assert b'qemu: uncaught target signal 11' in error.value.stderr

    calls.clear()
    resets.clear()

    def always(args, **kwargs):
        calls.append(args)
        raise subprocess.CalledProcessError(1, args)

    monkeypatch.setattr(source_build, 'run', always)
    with pytest.raises(subprocess.CalledProcessError):
        source_build.run_with_retry(['x'],
                                    timeout=1,
                                    reset=lambda: resets.append(True))
    assert len(calls) == 1 and not resets
