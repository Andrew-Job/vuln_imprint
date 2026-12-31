"""The user entrypoint of the release bundle: integrity check and image scanning."""
from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
from pathlib import Path

from factory.hashing import sha256_file

LAUNCHER = Path(__file__).resolve().parents[1] / 'tools/vulnimprint.sh'
ELF = b'\x7fELF' + bytes(80)

# Stands in for the native scanner: reports what it was asked to scan.
FAKE_SCANNER = """#!/bin/sh
printf 'ARGS: %s\\n' "$*"
printf 'CWD: %s\\n' "$(pwd -P)"
find . -type f 2>/dev/null | sort | sed 's/^/FILE: /'
exit "${FAKE_EXIT:-0}"
"""
FAKE_DOCKER = """#!/bin/sh
printf '%s\\n' "$*" >> "$DOCKER_LOG"
case "$1" in
  create) printf 'container-1\\n' ;;
  export) [ -z "${DOCKER_EXPORT_FAILS:-}" ] || exit 1; cat "$DOCKER_TAR" ;;
  rm) ;;
esac
"""


def _tools_path(tmp_path: Path, *extra: Path) -> str:
    """PATH for the launcher; adds a sha256sum shim on systems without one."""
    shim = tmp_path / 'shim'
    shim.mkdir(exist_ok=True)
    if not any((Path(d) / 'sha256sum').exists() for d in ('/usr/bin', '/bin')):
        script = shim / 'sha256sum'
        script.write_text('#!/bin/sh\nexec shasum -a 256 "$@"\n')
        script.chmod(0o755)
    return ':'.join([str(shim), *map(str, extra), '/usr/bin', '/bin'])


def _bundle(tmp_path: Path) -> Path:
    root = tmp_path / 'vulnimprint'
    (root / 'bin').mkdir(parents=True)
    db = root / 'share/vulnimprint/db'
    db.mkdir(parents=True)
    (db / 'database.yarc').write_bytes(b'compiled database sample')
    (db / 'SHA256SUMS'
    ).write_text(f"{sha256_file(db / 'database.yarc')}  database.yarc\n")
    (root / 'share/vulnimprint/RELEASE_VERSION').write_text('v0.1.0\n')
    launcher = root / 'bin/vulnimprint'
    shutil.copy2(LAUNCHER, launcher)
    launcher.chmod(0o755)
    scanner = root / 'bin/vulnimprint-scan'
    scanner.write_text(FAKE_SCANNER)
    scanner.chmod(0o755)
    return launcher


def _run(launcher: Path, tmp_path: Path, *args: str, extra_path=(), **env):
    return subprocess.run(
        [str(launcher), *args],
        capture_output=True,
        text=True,
        env={
            'PATH': _tools_path(tmp_path, *extra_path),
            'HOME': str(tmp_path),
            'TMPDIR': str(tmp_path / 'tmp'),
            **env
        })


def _root_filesystem(base: Path) -> Path:
    """An image-like tree: ELF files, a link, a script, data and a tiny file."""
    (base / 'usr/lib').mkdir(parents=True)
    (base / 'usr/bin').mkdir(parents=True)
    (base / 'usr/lib/libdemo.so.1').write_bytes(ELF)
    (base / 'usr/bin/my prog').write_bytes(ELF)  # a space in the name
    os.symlink('libdemo.so.1', base / 'usr/lib/libdemo.so')
    (base / 'usr/bin/run.sh').write_text('#!/bin/sh\necho hi\n' * 8)
    (base / 'usr/bin/tiny').write_bytes(b'\x7fELF')
    return base


def test_database_integrity_is_checked_before_scanning(tmp_path):
    (tmp_path / 'tmp').mkdir()
    launcher = _bundle(tmp_path)
    target = tmp_path / 'sample.elf'
    target.write_bytes(ELF)
    ok = _run(launcher, tmp_path, 'scan', '--json', str(target))
    assert ok.returncode == 0
    assert '--compiled' in ok.stdout and f'--json {target}' in ok.stdout
    (tmp_path /
     'vulnimprint/share/vulnimprint/db/database.yarc').write_bytes(b'tampered')
    for command in ('scan', 'scan-rootfs'):
        bad = _run(launcher, tmp_path, command, str(target.parent))
        assert bad.returncode == 2 and 'integrity check failed' in bad.stderr


def test_scan_rootfs_passes_original_tree_to_scanner(tmp_path):
    (tmp_path / 'tmp').mkdir()
    launcher = _bundle(tmp_path)
    rootfs = _root_filesystem(tmp_path / 'rootfs')
    result = _run(launcher, tmp_path, 'scan-rootfs', '--json', str(rootfs))
    assert result.returncode == 0, result.stderr
    assert '--rootfs --json .' in result.stdout
    assert f'CWD: {rootfs.resolve()}' in result.stdout
    assert list((tmp_path / 'tmp').iterdir()) == []


def test_scan_rootfs_propagates_the_scanner_status_and_cleans_up(tmp_path):
    (tmp_path / 'tmp').mkdir()
    launcher = _bundle(tmp_path)
    rootfs = _root_filesystem(tmp_path / 'rootfs')
    result = _run(launcher, tmp_path, 'scan-rootfs', str(rootfs), FAKE_EXIT='2')
    assert result.returncode == 2
    assert list((tmp_path / 'tmp').iterdir()) == []


def test_scan_rootfs_rejects_missing_directory(tmp_path):
    (tmp_path / 'tmp').mkdir()
    launcher = _bundle(tmp_path)
    missing = _run(launcher, tmp_path, 'scan-rootfs', str(tmp_path / 'nope'))
    assert missing.returncode == 2 and 'not a directory' in missing.stderr


def _image_tar(tmp_path: Path) -> Path:
    archive = tmp_path / 'image.tar'
    rootfs = _root_filesystem(tmp_path / 'image-root')
    with tarfile.open(archive, 'w') as tar:
        tar.add(rootfs, arcname='.')
    return archive


def _fake_docker(tmp_path: Path) -> Path:
    directory = tmp_path / 'fakebin'
    directory.mkdir()
    docker = directory / 'docker'
    docker.write_text(FAKE_DOCKER)
    docker.chmod(0o755)
    return directory


def test_symlinked_launcher_finds_its_installation(tmp_path):
    (tmp_path / 'tmp').mkdir()
    launcher = _bundle(tmp_path)
    link = tmp_path / 'vulnimprint' / '../link'
    link.symlink_to(launcher)
    result = _run(link, tmp_path, 'version', PATH=os.environ['PATH'])
    assert result.returncode == 0, result.stderr
    assert result.stdout == 'v0.1.0\n'


def test_scan_image_exports_scans_and_removes_the_container(tmp_path):
    (tmp_path / 'tmp').mkdir()
    launcher = _bundle(tmp_path)
    log = tmp_path / 'docker.log'
    result = _run(launcher,
                  tmp_path,
                  'scan-image',
                  '--json',
                  'example/app:1',
                  extra_path=[_fake_docker(tmp_path)],
                  DOCKER_LOG=str(log),
                  DOCKER_TAR=str(_image_tar(tmp_path)))
    assert result.returncode == 0, result.stderr
    assert '--rootfs --json .' in result.stdout
    assert 'FILE: ./usr/lib/libdemo.so.1' in result.stdout
    calls = log.read_text().splitlines()
    assert calls[0] == 'create --platform linux/amd64 -- example/app:1 /none'
    assert calls[1] == 'export container-1'
    assert calls[-1] == 'rm -f -v container-1'
    assert list((tmp_path / 'tmp').iterdir()) == []


def test_failed_export_still_removes_the_container(tmp_path):
    (tmp_path / 'tmp').mkdir()
    launcher = _bundle(tmp_path)
    log = tmp_path / 'docker.log'
    result = _run(launcher,
                  tmp_path,
                  'scan-image',
                  'example/app:1',
                  extra_path=[_fake_docker(tmp_path)],
                  DOCKER_LOG=str(log),
                  DOCKER_TAR=str(_image_tar(tmp_path)),
                  DOCKER_EXPORT_FAILS='1')
    assert result.returncode == 2 and 'cannot export' in result.stderr
    assert log.read_text().splitlines()[-1] == 'rm -f -v container-1'
    assert list((tmp_path / 'tmp').iterdir()) == []


def test_scan_image_requires_docker(tmp_path):
    (tmp_path / 'tmp').mkdir()
    launcher = _bundle(tmp_path)
    # Isolate PATH from the host, including runners with Docker installed.
    # The launcher needs dirname before it checks for Docker.
    tools = tmp_path / 'no-docker'
    tools.mkdir()
    dirname = shutil.which('dirname')
    assert dirname is not None
    (tools / 'dirname').symlink_to(dirname)
    result = _run(launcher,
                  tmp_path,
                  'scan-image',
                  'example/app:1',
                  PATH=str(tools))
    assert result.returncode == 2 and 'docker is required' in result.stderr


def test_rootfs_preserves_elf_paths_and_scan_status(tmp_path):
    root = tmp_path / 'product'
    db = root / 'share/vulnimprint/db'
    db.mkdir(parents=True)
    (root / 'bin').mkdir()
    (db / 'database.yarc').write_bytes(b'compiled database fixture')
    (db / 'SHA256SUMS'
    ).write_text(f"{sha256_file(db / 'database.yarc')}  database.yarc\n")
    (db.parent / 'RELEASE_VERSION').write_text('v0.1.0\n')
    launcher = root / 'bin/vulnimprint'
    shutil.copy2(
        Path(__file__).resolve().parents[1] / 'tools/vulnimprint.sh', launcher)
    launcher.chmod(0o755)
    # The launcher must preserve arbitrary directory names and native status.
    tree = tmp_path / 'rootfs\n'
    tree.mkdir()
    name = '-program\nwith\twhitespace '
    (tree / name).write_bytes(ELF)
    (tree / 'truncated').write_bytes(b'\x7fELF')
    (tree / 'not-elf').write_bytes(b'plain text')
    (tree / 'link').symlink_to(tree / name)
    scanner = root / 'bin/vulnimprint-scan'
    scanner.write_text('#!/bin/sh\n'
                       'test "$1" = scan || exit 99\n'
                       'test "$6" = --rootfs || exit 99\n'
                       'test "$7" = --json || exit 99\n'
                       'test "$8" = . || exit 99\n'
                       'find . -type f -print0\n'
                       'exit 7\n')
    scanner.chmod(0o755)
    result = subprocess.run([str(launcher), 'scan-rootfs', '--json',
                             str(tree)],
                            capture_output=True,
                            timeout=30)
    assert result.returncode == 7, result.stderr
    assert set(result.stdout.split(b'\0')) == {
        b'', b'./' + name.encode(), b'./truncated', b'./not-elf'
    }
