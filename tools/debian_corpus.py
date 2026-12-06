"""Acquire ready-made Debian binaries (and debug symbols) for CVE research.

Binaries come from the immutable https://snapshot.debian.org archive, so a
given ``(source, version, binary, architecture)`` always resolves to the same
bytes. Every download is verified against the archive's SHA-1 name and its
SHA-256 is recorded for the evidence trail. Nothing here executes downloaded
code: ``.deb`` members are unpacked with bounded, link-free extraction.
"""
from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from factory.hashing import sha256_file

SNAPSHOT = 'https://snapshot.debian.org'
# Serves the debug info of Debian packages by ELF build ID.
DEBUGINFOD = 'https://debuginfod.debian.net'
MAX_DEBUGINFO_BYTES = 1 << 30
MAX_DEB_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 512 * 1024 * 1024
# Source versions and binary-only rebuild listings can grow after upload.
# Cache these for a day; verified content-addressed files stay immutable.
LISTING_MAX_AGE = 24 * 60 * 60
_NAME = re.compile(r'[a-z0-9][a-z0-9+.-]*\Z')
_VERSION = re.compile(r'[A-Za-z0-9.+~:-]+\Z')


def elf_build_id(path: Path) -> str | None:
    """The GNU build ID of an ELF file, or None when it has none."""
    from elftools.elf.elffile import ELFFile

    with Path(path).open('rb') as stream:
        section = ELFFile(stream).get_section_by_name('.note.gnu.build-id')
        if section is None:
            return None
        for note in section.iter_notes():
            if note['n_name'] == 'GNU' and note['n_type'] == 'NT_GNU_BUILD_ID':
                return note['n_desc']
    return None


class HTTPSOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Never allow a trusted HTTPS endpoint to downgrade its transfer."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != 'https':
            raise urllib.error.HTTPError(req.full_url, code,
                                         'non-HTTPS redirect rejected', headers,
                                         fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(HTTPSOnlyRedirect())


def _atomic_write(path: Path, data: bytes) -> None:
    """Publish *data* at *path* so readers never observe a partial file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix='.tmp-')
    try:
        with os.fdopen(handle, 'wb') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


class CorpusError(RuntimeError):
    """A package artifact is unavailable or failed verification."""


class ArtifactUnavailable(CorpusError):
    """The archive has no binary for this architecture or build ID."""


def _order(char: str) -> int:
    if char == '~':
        return -1
    if char.isdigit():
        return 0
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _compare_part(left: str, right: str) -> int:
    """Compare one upstream/revision string with dpkg's algorithm."""
    i = j = 0
    while i < len(left) or j < len(right):
        first = 0
        while (i < len(left) and
               not left[i].isdigit()) or (j < len(right) and
                                          not right[j].isdigit()):
            a = _order(left[i]) if i < len(left) else 0
            b = _order(right[j]) if j < len(right) else 0
            if a != b:
                return -1 if a < b else 1
            i += 1
            j += 1
        while i < len(left) and left[i] == '0':
            i += 1
        while j < len(right) and right[j] == '0':
            j += 1
        while i < len(left) and left[i].isdigit() and j < len(
                right) and right[j].isdigit():
            if not first:
                first = (left[i] > right[j]) - (left[i] < right[j])
            i += 1
            j += 1
        if i < len(left) and left[i].isdigit():
            return 1
        if j < len(right) and right[j].isdigit():
            return -1
        if first:
            return first
    return 0


def _split(version: str) -> tuple[int, str, str]:
    epoch = 0
    if ':' in version:
        head, version = version.split(':', 1)
        epoch = int(head)
    upstream, _, revision = version.rpartition('-')
    if not upstream:
        upstream, revision = version, ''
    return epoch, upstream, revision


def compare_versions(left: str, right: str) -> int:
    """Return -1/0/1 following ``dpkg --compare-versions`` ordering."""
    for value in (left, right):
        if not _VERSION.fullmatch(value):
            raise ValueError(f'invalid Debian version: {value!r}')
    (le, lu, lr), (re_, ru, rr) = _split(left), _split(right)
    if le != re_:
        return -1 if le < re_ else 1
    return _compare_part(lu, ru) or _compare_part(lr, rr)


def ar_entries(data: bytes) -> list[tuple[str, bytes]]:
    """All members of an ``ar`` archive in order.

    Handles the GNU long-name table and the BSD ``#1/N`` form, and skips the
    symbol tables of static libraries. Names may repeat in static libraries.
    """
    if not data.startswith(b'!<arch>\n'):
        raise CorpusError('not an ar archive')
    entries, long_names, offset = [], b'', 8
    while offset < len(data):
        if len(data) - offset < 60:
            raise CorpusError('truncated ar member header')
        header = data[offset:offset + 60]
        if header[58:60] != b'`\n':
            raise CorpusError('corrupt ar header')
        try:
            name = header[:16].decode('ascii').strip()
        except UnicodeDecodeError as exc:
            raise CorpusError('invalid ar member name') from exc
        try:
            size = int(header[48:58].decode('ascii').strip())
        except ValueError as exc:
            raise CorpusError('corrupt ar member size') from exc
        offset += 60
        if size < 0 or offset + size > len(data):
            raise CorpusError('corrupt ar member size')
        body = data[offset:offset + size]
        offset += size
        if size & 1:
            if data[offset:offset + 1] != b'\n':
                raise CorpusError('missing or invalid ar member padding')
            offset += 1
        if name in ('/', '/SYM64/', '__.SYMDEF', '__.SYMDEF SORTED'):
            continue  # symbol table
        if name == '//':
            long_names = body
            continue
        if re.fullmatch(r'/\d+', name):  # GNU long name: offset into the table
            start = int(name[1:])
            end = long_names.find(b'/\n', start)
            if not 0 <= start < len(long_names) or end < 0:
                raise CorpusError('corrupt ar long-name reference')
            name = long_names[start:end].decode('utf-8', 'surrogateescape')
        elif name.startswith(
                '#1/'):  # BSD long name stored in front of the data
            if not name[3:].isdigit() or int(name[3:]) > len(body):
                raise CorpusError('corrupt ar long-name reference')
            length = int(name[3:])
            name, body = body[:length].rstrip(b'\0').decode(
                'utf-8', 'surrogateescape'), body[length:]
        else:
            name = name.rstrip('/')
        if not name or '\x00' in name:
            raise CorpusError('invalid ar member name')
        entries.append((name, body))
    return entries


def ar_members(data: bytes) -> dict[str, bytes]:
    """Members of a Debian package container (``.deb``) by name."""
    members: dict[str, bytes] = {}
    for name, body in ar_entries(data):
        if name in members:
            raise CorpusError('corrupt or duplicate ar member')
        members[name] = body
    return members


@contextmanager
def _data_tar(deb: Path, payload: str, data: bytes):
    if not payload.endswith('.zst'):
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            yield archive
        return
    # dpkg-deb handles zstd without extracting paths or running package scripts.
    # Bound the full decompressed stream, including non-regular tar entries.
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen(['dpkg-deb', '--fsys-tarfile',
                               str(deb)],
                              stdout=subprocess.PIPE) as process:
            try:
                total = 0
                while block := process.stdout.read(1 << 20):
                    total += len(block)
                    if total > 2 * MAX_MEMBER_BYTES:
                        raise CorpusError('deb expands beyond the safety limit')
                    output.write(block)
                if process.wait():
                    raise CorpusError(f'{deb}: dpkg-deb decompression failed')
            finally:
                if process.poll() is None:
                    process.kill()
        output.seek(0)
        with tarfile.open(fileobj=output, mode='r:') as archive:
            yield archive


def extract_deb(deb: Path, destination: Path) -> list[Path]:
    """Unpack regular files of a ``.deb`` into *destination* safely."""
    if Path(deb).stat().st_size > MAX_DEB_BYTES:
        raise CorpusError('deb exceeds size limit')
    members = ar_members(Path(deb).read_bytes())
    payload = next((n for n in members if n.startswith('data.tar')), None)
    if payload is None:
        raise CorpusError('deb has no data.tar member')
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    written, total = [], 0
    with _data_tar(Path(deb).resolve(), payload, members[payload]) as archive:
        for member in archive:
            if not member.isfile():
                continue  # directories, symlinks and devices are never created
            parts = Path(member.name).parts
            if member.name.startswith('/') or '..' in parts:
                raise CorpusError(f'unsafe deb member: {member.name}')
            total += member.size
            if member.size > MAX_MEMBER_BYTES or total > 2 * MAX_MEMBER_BYTES:
                raise CorpusError('deb expands beyond the safety limit')
            target = (destination / member.name).resolve()
            if not target.is_relative_to(destination):
                raise CorpusError(f'unsafe deb member: {member.name}')
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if target.exists():
                raise CorpusError(f'duplicate deb member: {member.name}')
            with source, target.open('xb') as output:
                shutil.copyfileobj(source, output, length=1 << 20)
            if target.stat().st_size != member.size:
                raise CorpusError(f'truncated deb member: {member.name}')
            written.append(target)
    return written


class Snapshot:
    """Cached, hash-verifying client for snapshot.debian.org."""

    download_roots = (SNAPSHOT, DEBUGINFOD)
    debug_url = DEBUGINFOD

    def __init__(self, cache: Path, timeout: int = 120):
        self.cache = Path(cache)
        self.cache.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout

    def _transfer(self, url, limit, output, attempts=3):
        """Stream a bounded HTTPS response; discard partial retries."""
        if not url.startswith(tuple(
                root + '/' for root in self.download_roots)):
            hosts = ' and '.join(
                urlsplit(root).netloc for root in self.download_roots)
            raise CorpusError(f'only {hosts} are permitted')
        failure = None
        for _ in range(attempts):
            output.seek(0)
            output.truncate()
            try:
                with _OPENER.open(url, timeout=self.timeout) as reply:
                    header = reply.headers.get('Content-Length')
                    try:
                        expected = int(header) if header is not None else None
                    except ValueError as exc:
                        raise CorpusError(
                            f'{url}: invalid Content-Length') from exc
                    if expected is not None and not 0 <= expected <= limit:
                        raise CorpusError(f'{url}: invalid response length')
                    size = 0
                    while block := reply.read(1 << 20):
                        size += len(block)
                        if size > limit:
                            raise CorpusError(
                                f'{url}: response exceeds {limit} bytes')
                        output.write(block)
                if expected is not None and size != expected:
                    failure = CorpusError(
                        f'{url}: truncated ({size} of {expected} bytes)')
                    continue
                return
            except urllib.error.HTTPError as exc:
                failure = exc
                if exc.code in (404, 410):
                    raise ArtifactUnavailable(f'{url}: {exc}') from exc
                if 400 <= exc.code < 500 or 300 <= exc.code < 400:
                    break
            except (urllib.error.URLError, TimeoutError, OSError,
                    http.client.HTTPException) as exc:
                failure = exc
        raise CorpusError(f'{url}: {failure}') from failure

    def _fetch(self, url: str, limit: int, attempts: int = 3) -> bytes:
        """Small API responses only; binary artifacts stream to disk."""
        output = io.BytesIO()
        self._transfer(url, limit, output, attempts)
        return output.getvalue()

    def _download(self, url, limit, path, verify):
        """Publish a complete artifact only after validating its identity."""
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(dir=path.parent, prefix='.tmp-')
        temporary = Path(name)
        try:
            with os.fdopen(handle, 'w+b') as output:
                self._transfer(url, limit, output)
                output.flush()
                os.fsync(output.fileno())
            verify(temporary)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    def _json(self, path: str, max_age: float | None = None) -> dict:
        cached = self.cache / 'api' / (
            hashlib.sha256(path.encode()).hexdigest() + '.json')
        if cached.is_file() and (max_age is None or time.time() -
                                 cached.stat().st_mtime < max_age):
            try:
                return json.loads(cached.read_text())
            except ValueError:
                pass  # damaged entry: fetch it again
        data = json.loads(self._fetch(SNAPSHOT + path, 32 << 20))
        _atomic_write(cached, json.dumps(data).encode())
        return data

    def versions(self, source: str) -> list[str]:
        if not _NAME.fullmatch(source):
            raise ValueError('invalid source package name')
        found = [
            r['version'] for r in self._json(f'/mr/package/{source}/',
                                             LISTING_MAX_AGE)['result']
        ]
        found.sort(key=_VersionKey)
        return found

    def binary_packages(self, source: str,
                        version: str) -> list[tuple[str, str]]:
        if not _NAME.fullmatch(source) or not _VERSION.fullmatch(version):
            raise ValueError('invalid source package name or version')
        data = self._json(f'/mr/package/{source}/{version}/binpackages',
                          LISTING_MAX_AGE)
        # Binary-only rebuilds (binNMU) can have a distinct version.
        return sorted({(row['name'], row['version']) for row in data['result']})

    def deb(self, binary: str, version: str, arch: str = 'amd64') -> Path:
        """Download one ``.deb`` (verified) and return its cached path."""
        if not _NAME.fullmatch(binary) or not _VERSION.fullmatch(version):
            raise ValueError('invalid binary package name or version')
        data = self._json(f'/mr/binary/{binary}/{version}/binfiles')
        hashes = [
            r['hash'] for r in data['result'] if r['architecture'] == arch
        ]
        if not hashes:
            hashes = [
                r['hash'] for r in data['result'] if r['architecture'] == 'all'
            ]
        if not hashes:
            raise ArtifactUnavailable(f'{binary} {version}: no {arch} file')
        if len(hashes) != 1:
            raise CorpusError(
                f'{binary} {version}: {len(hashes)} candidate files for {arch}')
        digest = hashes[0]
        if not re.fullmatch(r'[0-9a-f]{40}', digest):
            raise CorpusError('unexpected snapshot file hash')
        path = self.cache / 'debs' / f'{digest}.deb'

        def verify(candidate):
            with candidate.open('rb') as stream:
                actual = hashlib.file_digest(
                    stream,
                    lambda: hashlib.sha1(usedforsecurity=False)).hexdigest()
            if actual != digest:
                raise CorpusError(f'{binary} {version}: SHA-1 mismatch')

        if path.is_file():
            try:
                verify(path)
                return path
            except CorpusError:
                path.unlink()
        try:
            self._download(f'{SNAPSHOT}/file/{digest}', MAX_DEB_BYTES, path,
                           verify)
        except ArtifactUnavailable as exc:
            raise CorpusError(
                f'{binary} {version}: listed file unavailable') from exc
        return path

    def debuginfo(self, identifier: str) -> Path | None:
        """Debug file for an ELF build ID from debuginfod, or None.

        The answer is content-addressed by build ID, and the downloaded file is
        accepted only when it carries the requested ID.
        """
        if not re.fullmatch(r'[0-9a-f]{20,64}', identifier):
            return None
        path = self.cache / 'debuginfod' / f'{identifier}.debug'
        if path.is_file():
            if _build_id_of(path) == identifier:
                return path
            path.unlink()

        def verify(candidate):
            if _build_id_of(candidate) != identifier:
                raise CorpusError('debug file build ID mismatch')

        try:
            self._download(f'{self.debug_url}/buildid/{identifier}/debuginfo',
                           MAX_DEBUGINFO_BYTES, path, verify)
        except ArtifactUnavailable:
            return None
        return path

    def unpack(self, binary: str, version: str, arch: str = 'amd64') -> Path:
        """Return a directory holding exactly the files of the package.

        The tree is trusted only while its recorded manifest (package digest,
        file set, sizes and SHA-256 values) still matches the disk; otherwise it
        is rebuilt in a staging directory and swapped in atomically.
        """
        deb = self.deb(binary, version, arch)
        target = self.cache / 'trees' / deb.stem
        digest = sha256_file(deb)
        if _tree_matches(target, digest):
            return target
        staging_root = self.cache / 'trees'
        staging_root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(dir=staging_root, prefix='.tmp-'))
        try:
            try:
                extract_deb(deb, staging)
            except (tarfile.TarError, EOFError) as exc:
                raise CorpusError(f'{deb}: invalid data.tar member') from exc
            _write_manifest(staging, digest)
            if target.exists():
                shutil.rmtree(target)
            os.replace(staging, target)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return target


_MANIFEST = '.complete'


def _tree_files(root: Path) -> dict[str, int]:
    return {
        str(p.relative_to(root)): p.stat().st_size
        for p in sorted(root.rglob('*'))
        if p.is_file() and p.name != _MANIFEST
    }


def _write_manifest(root: Path, deb_sha256: str) -> None:
    files = {
        name: {
            'size': size,
            'sha256': sha256_file(root / name)
        } for name, size in _tree_files(root).items()
    }
    (root / _MANIFEST).write_text(
        json.dumps({
            'deb_sha256': deb_sha256,
            'files': files
        }, sort_keys=True))


def _tree_matches(root: Path, deb_sha256: str) -> bool:
    try:
        manifest = json.loads((root / _MANIFEST).read_text())
        files = _tree_files(root)
        if (manifest['deb_sha256'] != deb_sha256 or
                set(manifest['files']) != set(files)):
            return False
        return all(
            files[name] == meta['size'] and sha256_file(root /
                                                        name) == meta['sha256']
            for name, meta in manifest['files'].items())
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _build_id_of(path: Path) -> str | None:
    try:
        return elf_build_id(path)
    except Exception:  # not an ELF file: treat as a failed download
        return None


class _VersionKey:
    __slots__ = ('value',)

    def __init__(self, value: str):
        self.value = value

    def __lt__(self, other: '_VersionKey') -> bool:
        return compare_versions(self.value, other.value) < 0
