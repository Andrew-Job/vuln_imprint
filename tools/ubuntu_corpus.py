"""Ready-made amd64 Ubuntu packages from signed APT snapshot indexes."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from collections import defaultdict
from datetime import datetime
from functools import cmp_to_key
from pathlib import Path, PurePosixPath

from factory.hashing import sha256_file
from tools.debian_corpus import (ArtifactUnavailable, CorpusError,
                                 MAX_DEB_BYTES, Snapshot, compare_versions)

SNAPSHOT = 'https://snapshot.ubuntu.com/ubuntu'
DEBUGINFOD = 'https://debuginfod.ubuntu.com'
KEYRING = Path('/usr/share/keyrings/ubuntu-archive-keyring.gpg')
_NAME = re.compile(r'[a-z0-9][a-z0-9+.-]*\Z')
_SOURCE = re.compile(r'([a-z0-9][a-z0-9+.-]*)(?: \(([^()\s]+)\))?\Z')
_VERSION = re.compile(r'[A-Za-z0-9.+~:-]+\Z')
_TIMESTAMP = re.compile(r'\d{8}T\d{6}Z\Z')


def _paragraphs(lines):
    """Read package index fields without retaining descriptions."""
    fields = {}
    wanted = {
        'Package', 'Source', 'Version', 'Architecture', 'Filename', 'Size',
        'SHA256'
    }
    for line in lines:
        line = line.rstrip('\r\n')
        if not line:
            if fields:
                yield fields
                fields = {}
        elif not line[0].isspace():
            key, _, value = line.partition(':')
            if key in wanted:
                fields[key] = value.strip()
    if fields:
        yield fields


def _apt_indexes(cache: Path, series: str, timestamps: list[str]):
    """Use APT to authenticate indexes, without reading host APT sources/hooks."""
    if not KEYRING.is_file():
        raise CorpusError(
            'Ubuntu archive keyring required: install ubuntu-keyring')
    cache = cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    (cache / 'lists' / 'partial').mkdir(parents=True, exist_ok=True)
    (cache / 'status').touch()
    empty = cache / 'empty'
    empty.mkdir(exist_ok=True)
    config = cache / 'apt.conf'
    config.write_text(f'Dir::Etc::parts {json.dumps(str(empty))};\n'
                      'Dir::Etc::main "/dev/null";\n'
                      '#clear APT::Architectures;\n'
                      'APT::Architectures { "amd64"; };\n')
    sources = cache / 'sources.list'
    roots = [f'{SNAPSHOT}/{stamp}' for stamp in timestamps]
    pockets = (series, f'{series}-updates', f'{series}-security',
               f'{series}-backports')
    sources.write_text(''.join(
        f'deb [arch=amd64 signed-by={KEYRING} check-valid-until=no] '
        f'{root}/ {pocket} main universe restricted multiverse\n'
        for root in roots
        for pocket in pockets))
    options = {
        'Dir::Etc::sourcelist': sources,
        'Dir::Etc::sourceparts': empty,
        'Dir::Etc::preferences': '/dev/null',
        'Dir::Etc::preferencesparts': empty,
        'Dir::State::lists': cache / 'lists',
        'Dir::State::status': cache / 'status',
        'Dir::Cache': cache,
        'APT::Architecture': 'amd64',
        'Acquire::Languages': 'none',
        'APT::Get::List-Cleanup': 'true',
        'APT::Update::Error-Mode': 'any',
    }
    args = ['apt-get'] + [
        arg for key, value in options.items()
        for arg in ('-o', f'{key}={value}')
    ]
    env = {**os.environ, 'APT_CONFIG': str(config), 'LC_ALL': 'C'}
    subprocess.run([*args, 'update'],
                   env=env,
                   check=True,
                   timeout=600,
                   stdout=subprocess.DEVNULL)
    listing = subprocess.run([
        *args, 'indextargets', '--format', '$(FILENAME)\t$(URI)',
        'Created-By: Packages'
    ],
                             env=env,
                             check=True,
                             timeout=60,
                             text=True,
                             capture_output=True).stdout
    if not listing.strip():
        raise CorpusError(
            'Ubuntu snapshot has no authenticated package indexes')
    for row in listing.splitlines():
        filename, uri = row.split('\t', 1)
        root = next((r for r in roots if uri.startswith(r + '/dists/')), None)
        if root is None:
            raise CorpusError(f'unexpected APT index: {uri}')
        # apt-helper reads APT's compressed list files directly.
        with subprocess.Popen(['/usr/lib/apt/apt-helper', 'cat-file', filename],
                              stdout=subprocess.PIPE,
                              text=True,
                              encoding='utf-8',
                              errors='strict') as process:
            try:
                for fields in _paragraphs(process.stdout):
                    yield root, fields
                if process.wait():
                    raise CorpusError(f'cannot read package index {filename}')
            finally:
                if process.poll() is None:
                    process.kill()


class UbuntuSnapshot(Snapshot):
    """A set of exact Ubuntu archive snapshots, indexed by source version."""

    download_roots = (SNAPSHOT, DEBUGINFOD)
    debug_url = DEBUGINFOD

    def __init__(self, cache: Path, series: str, timestamps: list[str],
                 sources):
        if not isinstance(series, str) or not re.fullmatch('[a-z]+', series):
            raise ValueError('invalid Ubuntu series (for example noble)')
        if (not isinstance(timestamps, list) or not timestamps or
                any(not isinstance(t, str) or not _TIMESTAMP.fullmatch(t)
                    for t in timestamps)):
            raise ValueError('Ubuntu snapshots require YYYYMMDDTHHMMSSZ dates')
        for stamp in timestamps:
            datetime.strptime(stamp, '%Y%m%dT%H%M%SZ')
        timestamps = sorted(set(timestamps))
        super().__init__(Path(cache) / 'ubuntu')
        self.packages = defaultdict(set)
        self.files = {}
        index_key = hashlib.sha256(' '.join(timestamps).encode()).hexdigest()
        for root, fields in _apt_indexes(
                self.cache / 'apt' / series / index_key, series, timestamps):
            source = _SOURCE.fullmatch(
                fields.get('Source', fields.get('Package', '')))
            if source is None or source[1] not in sources:
                continue
            name, version = fields['Package'], fields['Version']
            source_version = source[2] or version
            arch = fields['Architecture']
            if arch not in ('amd64', 'all'):
                continue
            if not (_NAME.fullmatch(name) and _VERSION.fullmatch(version) and
                    _VERSION.fullmatch(source_version)):
                raise CorpusError('invalid Ubuntu package identity')
            filename, digest = fields['Filename'], fields['SHA256']
            path = PurePosixPath(filename)
            if (not filename.startswith('pool/') or '..' in path.parts or
                    not re.fullmatch(r'[A-Za-z0-9_+./~:-]+', filename) or
                    not re.fullmatch('[0-9a-f]{64}', digest)):
                raise CorpusError('invalid Ubuntu package path or SHA-256')
            size = int(fields['Size'])
            if size <= 0:
                raise CorpusError('invalid Ubuntu package size')
            identity = (name, version, arch)
            previous = self.files.get(identity)
            if previous and previous[1:] != (digest, size):
                raise CorpusError(f'conflicting Ubuntu artifacts: {identity}')
            self.files[identity] = (f'{root}/{filename}', digest, size)
            self.packages[(source[1], source_version)].add((name, version))

    def versions(self, source: str) -> list[str]:
        return sorted(
            (version for name, version in self.packages if name == source),
            key=cmp_to_key(compare_versions))

    def binary_packages(self, source: str,
                        version: str) -> list[tuple[str, str]]:
        packages = self.packages.get((source, version))
        if not packages:
            raise ArtifactUnavailable(
                f'{source} {version}: not in Ubuntu snapshots')
        return sorted(packages)

    def deb(self, binary: str, version: str, arch: str = 'amd64') -> Path:
        if arch != 'amd64':
            raise ArtifactUnavailable(
                f'unsupported Ubuntu architecture: {arch}')
        artifact = self.files.get((binary, version, arch)) or self.files.get(
            (binary, version, 'all'))
        if artifact is None:
            raise ArtifactUnavailable(f'{binary} {version}: no {arch} package')
        url, digest, size = artifact
        if size > MAX_DEB_BYTES:
            raise CorpusError(f'{binary} {version}: package exceeds size limit')
        path = self.cache / 'debs' / f'{digest}.deb'

        def verify(candidate):
            if (candidate.stat().st_size != size or
                    sha256_file(candidate) != digest):
                raise CorpusError(
                    f'{binary} {version}: size or SHA-256 mismatch')

        if path.is_file():
            try:
                verify(path)
                return path
            except CorpusError:
                path.unlink()
        try:
            self._download(url, size, path, verify)
        except ArtifactUnavailable as exc:
            raise CorpusError(
                f'{binary} {version}: listed file unavailable') from exc
        return path
