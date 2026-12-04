"""Acquire ready-made Debian binaries (and debug symbols) for CVE research.

Binaries come from the immutable https://snapshot.debian.org archive, so a
given ``(source, version, binary, architecture)`` always resolves to the same
bytes. Every download is verified against the archive's SHA-1 name and its
SHA-256 is recorded for the evidence trail. Nothing here executes downloaded
code: ``.deb`` members are unpacked with bounded, link-free extraction.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

from factory.hashing import sha256_file

SNAPSHOT = 'https://snapshot.debian.org'
MAX_DEB_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 512 * 1024 * 1024
_NAME = re.compile(r'[a-z0-9][a-z0-9+.-]*\Z')
_VERSION = re.compile(r'[A-Za-z0-9.+~:-]+\Z')


def _sha1(data: bytes) -> str:
    # snapshot.debian.org names files by SHA-1; used only as an archive
    # identifier, never for security. SHA-256 is recorded separately.
    return hashlib.sha1(data, usedforsecurity=False).hexdigest()


# HTTPS only: no file:, ftp: or other handlers are installed.
_OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler())


class CorpusError(RuntimeError):
    """A Debian artifact is unavailable or failed verification."""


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


def ar_members(data: bytes) -> dict[str, bytes]:
    """Parse a Debian ``ar`` container (``.deb``) into name -> bytes."""
    if not data.startswith(b'!<arch>\n'):
        raise CorpusError('not an ar archive')
    members, offset = {}, 8
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        if header[58:60] != b'`\n':
            raise CorpusError('corrupt ar header')
        name = header[:16].decode('ascii').strip().rstrip('/')
        try:
            size = int(header[48:58].decode('ascii').strip())
        except ValueError as exc:
            raise CorpusError('corrupt ar member size') from exc
        offset += 60
        if size < 0 or offset + size > len(data) or name in members:
            raise CorpusError('corrupt or duplicate ar member')
        members[name] = data[offset:offset + size]
        offset += size + (size & 1)
    return members


def extract_deb(deb: Path, destination: Path) -> list[Path]:
    """Unpack regular files of a ``.deb`` into *destination* safely."""
    members = ar_members(Path(deb).read_bytes())
    payload = next((n for n in members if n.startswith('data.tar')), None)
    if payload is None:
        raise CorpusError('deb has no data.tar member')
    if payload.endswith('.zst'):
        raise CorpusError('zstd-compressed debs are not supported')
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    written, total = [], 0
    with tarfile.open(fileobj=io.BytesIO(members[payload])) as archive:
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
            target.write_bytes(source.read())
            written.append(target)
    return written


class Snapshot:
    """Cached, hash-verifying client for snapshot.debian.org."""

    def __init__(self, cache: Path, timeout: int = 120):
        self.cache = Path(cache)
        self.cache.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout

    def _fetch(self, url: str, limit: int) -> bytes:
        if not url.startswith(SNAPSHOT + '/'):
            raise CorpusError('only snapshot.debian.org is permitted')
        try:
            with _OPENER.open(url, timeout=self.timeout) as reply:
                data = reply.read(limit + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CorpusError(f'{url}: {exc}') from exc
        if len(data) > limit:
            raise CorpusError(f'{url}: response exceeds {limit} bytes')
        return data

    def _json(self, path: str) -> dict:
        cached = self.cache / 'api' / (
            hashlib.sha256(path.encode()).hexdigest() + '.json')
        if cached.is_file():
            return json.loads(cached.read_text())
        data = json.loads(self._fetch(SNAPSHOT + path, 32 << 20))
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_text(json.dumps(data))
        return data

    def versions(self, source: str) -> list[str]:
        if not _NAME.fullmatch(source):
            raise ValueError('invalid source package name')
        found = [
            r['version'] for r in self._json(f'/mr/package/{source}/')['result']
        ]
        found.sort(key=_VersionKey)
        return found

    def binary_packages(self, source: str, version: str) -> list[str]:
        data = self._json(f'/mr/package/{source}/{version}/binpackages')
        return sorted({row['name'] for row in data['result']})

    def deb(self, binary: str, version: str, arch: str = 'amd64') -> Path:
        """Download one ``.deb`` (verified) and return its cached path."""
        if not _NAME.fullmatch(binary):
            raise ValueError('invalid binary package name')
        data = self._json(f'/mr/binary/{binary}/{version}/binfiles')
        hashes = [
            r['hash'] for r in data['result'] if r['architecture'] == arch
        ]
        if not hashes:
            hashes = [
                r['hash'] for r in data['result'] if r['architecture'] == 'all'
            ]
        if len(hashes) != 1:
            raise CorpusError(
                f'{binary} {version}: {len(hashes)} candidate files for {arch}')
        digest = hashes[0]
        if not re.fullmatch(r'[0-9a-f]{40}', digest):
            raise CorpusError('unexpected snapshot file hash')
        path = self.cache / 'debs' / f'{digest}.deb'
        if path.is_file():
            if _sha1(path.read_bytes()) == digest:
                return path
            path.unlink()
        blob = self._fetch(f'{SNAPSHOT}/file/{digest}', MAX_DEB_BYTES)
        if _sha1(blob) != digest:
            raise CorpusError(f'{binary} {version}: SHA-1 mismatch')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
        return path

    def unpack(self, binary: str, version: str, arch: str = 'amd64') -> Path:
        """Return a cached directory holding the extracted package files."""
        deb = self.deb(binary, version, arch)
        target = self.cache / 'trees' / deb.stem
        if not (target / '.complete').is_file():
            extract_deb(deb, target)
            (target / '.complete').write_text(sha256_file(deb) + '\n')
        return target


class _VersionKey:
    __slots__ = ('value',)

    def __init__(self, value: str):
        self.value = value

    def __lt__(self, other: '_VersionKey') -> bool:
        return compare_versions(self.value, other.value) < 0
