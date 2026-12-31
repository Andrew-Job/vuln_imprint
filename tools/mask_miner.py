#!/usr/bin/env python3
"""Derive CVE machine-code masks from Debian or Ubuntu affected/fixed binaries.

Pipeline (package artifacts are verified against archive hashes):

1. fetch the upstream fix diff referenced by the CVE record (OSV, via ``gh``);
2. translate the patch's pre-image lines into function ranges and addresses
   with the affected build's DWARF (``-dbgsym``);
3. decode only those functions, cut instruction-aligned masked windows;
4. keep windows that match the affected binaries and match *no* fixed build
   and *no* unrelated library, preferring windows built from patched lines.

The output is a candidate with its full control matrix. Mining proves that a
window separates the supplied builds; it does not prove the window is the
vulnerable computation. Records state that limitation explicitly.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from typing import NamedTuple
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path

from factory.disasm import disassemble, normalized_windows
from factory.elf import ELF, NoExecutableCode, UnsupportedBinary
from factory.hashing import sha256_file
from factory.patterns import Haystack, Pattern
from factory.signature_identity import CVE_ID
from tools.debian_corpus import (ArtifactUnavailable, CorpusError,
                                 HTTPSOnlyRedirect, Snapshot, ar_entries,
                                 elf_build_id)
from tools.patch_map import (function_ranges, map_patch, patched_function_names)

_OPENER = urllib.request.build_opener(HTTPSOnlyRedirect())
_PULL = re.compile(r'https://github\.com/([\w.-]+)/([\w.-]+)/pull/(\d+)\Z')
_COMMIT = re.compile(
    r'https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})\Z')
MAX_DIFF_BYTES = 8 << 20
# Candidate enumeration is unlimited unless max_candidates is positive.
DEFAULT_CANDIDATE_LIMIT = 0
# Unrelated controls: binary packages of *other* source packages.
# Unrelated code every candidate window must be absent from: common C libraries
# in their shared and static forms. A larger corpus makes a window that happens
# to occur elsewhere (compiler idioms, prologues) rarer among the survivors.
CONTROL_SOURCES = ('zlib', 'libpng1.6', 'openssl', 'libxml2', 'sqlite3',
                   'xz-utils', 'zstd', 'bzip2', 'pcre2', 'pcre3', 'freetype',
                   'libjpeg-turbo', 'tiff', 'curl', 'expat', 'c-ares',
                   'libssh2', 'libssh', 'nettle', 'gnutls28', 'brotli', 'lz4',
                   'libwebp', 'libidn2', 'libyaml', 'jansson', 'json-c',
                   'lcms2', 'cjson', 'libunistring', 'libgcrypt20',
                   'libgpg-error', 'mbedtls', 'giflib', 'libsodium', 'libffi',
                   'gmp', 'libtasn1-6', 'libpsl', 'libuv1', 'libevent',
                   'libarchive', 'libogg', 'libvorbis', 'fontconfig',
                   'harfbuzz', 'pixman', 'readline', 'libedit', 'lua5.4',
                   'libseccomp', 'nghttp2', 'snappy', 'libcap2', 'libbsd',
                   'libmd', 'libexpat', 'ncurses')
_LIB_BINARY = re.compile(r'(?:lib[a-z0-9+.-]*\d[a-z0-9+.-]*|zlib1g)\Z')
_SKIP_BINARY = re.compile(r'(-dev|-dbg|-dbgsym|-udeb|-doc|-bin|-tools)\Z')


def _gh_env() -> dict[str, str]:
    # gh (Go) uses the system trust store; a Python-oriented CA override
    # would replace that store and break api.github.com verification.
    return {
        k: v
        for k, v in os.environ.items()
        if k not in ('SSL_CERT_FILE', 'SSL_CERT_DIR')
    }


def _reference_urls(cve: str) -> list[str]:
    """Reference URLs of a CVE: OSV first, then the CNA's cvelistV5 record.

    OSV does not know every CVE (for example most curl advisories), while the
    CVE.org record lists the fix commits the CNA published.
    """
    urls: list[str] = []
    try:
        with _OPENER.open(f'https://api.osv.dev/v1/vulns/{cve}',
                          timeout=60) as reply:
            urls += [
                r.get('url', '')
                for r in json.loads(reply.read(8 << 20)).get('references', [])
            ]
    except (urllib.error.URLError, TimeoutError, ValueError):
        pass  # fall through to the CVE record
    year, number = cve.split('-')[1:]
    path = f'cves/{year}/{int(number) // 1000}xxx/{cve}.json'
    proc = subprocess.run([
        'gh', 'api', '-H', 'Accept: application/vnd.github.raw',
        f'repos/CVEProject/cvelistV5/contents/{path}'
    ],
                          capture_output=True,
                          text=True,
                          timeout=60,
                          check=False,
                          env=_gh_env())
    if proc.returncode == 0 and len(proc.stdout) <= MAX_DIFF_BYTES:
        try:
            record = json.loads(proc.stdout)
            urls += [
                r.get('url', '')
                for r in record['containers']['cna'].get('references', [])
            ]
        except (ValueError, KeyError, TypeError):
            pass
    return list(dict.fromkeys(urls))  # de-duplicate, keep order


def fix_diffs(cve: str) -> list[dict]:
    """Return upstream fix diffs for *cve* (OSV references, fetched via gh)."""
    if not CVE_ID.fullmatch(cve):
        raise ValueError('invalid CVE identifier')
    urls = _reference_urls(cve)
    found, unavailable = [], []
    for url in urls:
        if match := _PULL.fullmatch(url):
            endpoint = 'repos/{}/{}/pulls/{}'.format(*match.groups())
        elif match := _COMMIT.fullmatch(url):
            endpoint = 'repos/{}/{}/commits/{}'.format(*match.groups())
        else:
            continue
        proc = subprocess.run([
            'gh', 'api', '-H', 'Accept: application/vnd.github.diff', endpoint
        ],
                              capture_output=True,
                              text=True,
                              timeout=120,
                              check=False,
                              env=_gh_env())
        if proc.returncode or len(proc.stdout) > MAX_DIFF_BYTES:
            unavailable.append(url)
            continue
        found.append({'url': url, 'diff': proc.stdout})
    if unavailable:  # half of a fix would anchor masks to half of the change
        raise CorpusError('fix diffs could not be fetched: ' +
                          ', '.join(unavailable) +
                          '; check gh access or give "diffs" in a --job file')
    return found


def shared_objects(tree: Path) -> list[Path]:
    """Real (non-symlink) ELF shared objects below *tree*."""
    result = []
    for path in sorted(Path(tree).rglob('*.so*')):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open('rb') as stream:
            header = stream.read(20)
        if not header.startswith(b'\x7fELF'):
            continue  # linker scripts are not ELF binaries
        if len(header) < 20:
            raise CorpusError(f'{path}: truncated ELF header')
        if (header[4:6] != b'\x02\x01' or header[18:20] != b'\x3e\x00'):
            continue  # unsupported architecture
        try:
            ELF(path)
        except NoExecutableCode:
            continue
        except UnsupportedBinary as exc:
            raise CorpusError(f'{path}: {exc}') from exc
        result.append(path)
    return result


def library_family(path: Path) -> str:
    """Name without the version suffix: libxml2.so.16.1.4 -> libxml2.so."""
    return path.name.split('.so')[0] + '.so'


def debug_file(dbg_tree: Path, identifier: str) -> Path | None:
    path = (Path(dbg_tree) / 'usr/lib/debug/.build-id' / identifier[:2] /
            (identifier[2:] + '.debug'))
    return path if path.is_file() and elf_build_id(path) == identifier else None


def library_binaries(snap: Snapshot, source: str, version: str) -> list[Path]:
    """Unpack the runtime library packages of one source version."""
    names = [(name, binary_version)
             for name, binary_version in snap.binary_packages(source, version)
             if _LIB_BINARY.fullmatch(name) and not _SKIP_BINARY.search(name)]
    objects = []
    for name, binary_version in names:
        try:
            objects.extend(shared_objects(snap.unpack(name, binary_version)))
        except ArtifactUnavailable:
            continue  # no package for the selected architecture
    return objects


@dataclass
class ControlCorpus:
    regions: list[tuple[int, bytes]]
    files: int
    failures: list[dict]


def collect_controls(snap: Snapshot, exclude_source: str) -> ControlCorpus:
    """Resolve one control corpus per mining job, reporting missing inputs."""
    regions, failures, count = [], [], 0
    for source in CONTROL_SOURCES:
        if source == exclude_source:
            continue
        try:
            versions = snap.versions(source)
            if not versions:
                raise ArtifactUnavailable('no published versions')
            version = versions[-1]
        except (CorpusError, KeyError, OSError, ValueError) as exc:
            failures.append({'source': source, 'error': str(exc)})
            continue
        for form in ('shared', 'static'):
            try:
                paths = (library_binaries(snap, source, version)
                         if form == 'shared' else [
                             path for _, path in archive_objects(
                                 snap, source, version, failures=failures)
                         ])
            except (CorpusError, KeyError, OSError, ValueError) as exc:
                failures.append({
                    'source': source,
                    'version': version,
                    'form': form,
                    'error': str(exc)
                })
                continue
            if not paths:
                failures.append({
                    'source': source,
                    'version': version,
                    'form': form,
                    'error': 'no code for this architecture'
                })
            for path in paths:
                try:
                    regions.extend(_regions(path))
                    count += 1
                except NoExecutableCode:
                    continue
                except (UnsupportedBinary, OSError) as exc:
                    failures.append({
                        'source': source,
                        'version': version,
                        'form': form,
                        'path': str(path),
                        'error': str(exc)
                    })
    return ControlCorpus(regions, count, failures)


def _regions(path: Path) -> list[tuple[int, bytes]]:
    return ELF(path).executable_ranges()


def _base_name(symbol: str) -> str:
    """``name.isra.0`` / ``name.cold`` are compiler clones of ``name``."""
    return symbol.split('.')[0]


def function_streams(binary: Path, dbg: Path,
                     names: set[str]) -> dict[str, list[list]]:
    """Decode every function whose base name is in *names*.

    Returns ``base name -> [instruction list per matching symbol]``. Function
    bounds come from the debug file; the code is decoded from *binary*.
    """
    wanted = [f for f in function_ranges(dbg) if _base_name(f.name) in names]
    streams: dict[str, list[list]] = {}
    if not wanted:
        return streams
    decoded = disassemble(binary,
                          max_instructions=500000,
                          address_ranges=[(f.start, f.end) for f in wanted])
    for function in wanted:
        body = [i for i in decoded if function.start <= i.va < function.end]
        if body:
            streams.setdefault(_base_name(function.name), []).append(body)
    return streams


ISOLATION_CONTEXT = 3


def changed_instruction_vas(
        affected: list,
        fixed: list,
        context: int = ISOLATION_CONTEXT) -> tuple[set[int], set[int]]:
    """Addresses of affected instructions that the fix changed.

    Returns ``(changed, isolated)``. Instructions are compared by their
    relocation-normalised encoding, so a different call target or RIP
    displacement is not a change. A pure insertion in the fixed code (the
    typical missing guard) has no affected counterpart; the instructions on
    both sides of the insertion point are the anchor, because that is where the
    pre-fix code lacks the new check.

    ``isolated`` holds the changes surrounded on both sides by at least
    ``context`` unchanged instructions. A source edit looks like that; the
    register-allocation drift that one edit causes elsewhere in a function is a
    scatter of tiny differences with no such context.
    """
    left = [i.normalized.to_hex() for i in affected]
    right = [i.normalized.to_hex() for i in fixed]
    opcodes = difflib.SequenceMatcher(None, left, right,
                                      autojunk=False).get_opcodes()
    changed: set[int] = set()
    isolated: set[int] = set()
    for index, (tag, a0, a1, _b0, _b1) in enumerate(opcodes):
        if tag == 'equal':
            continue
        if tag == 'insert':
            hunk = affected[max(a0 - 1, 0):a0 + 1]
        else:
            hunk = affected[a0:a1]
        changed.update(i.va for i in hunk)
        before = opcodes[index - 1] if index else None
        after = opcodes[index + 1] if index + 1 < len(opcodes) else None
        if all(
                neighbour is None or
            (neighbour[0] == 'equal' and neighbour[2] - neighbour[1] >= context)
                for neighbour in (before, after)):
            isolated.update(i.va for i in hunk)
    return changed, isolated


def _best_counterpart(body: list, candidates: list[list]) -> list:
    """The fixed clone of a function most similar to the affected body."""
    left = [i.normalized.to_hex() for i in body]
    return max(
        candidates,
        key=lambda stream: difflib.SequenceMatcher(
            None, left, [i.normalized.to_hex()
                         for i in stream], autojunk=False).ratio())


def _patched_functions(dbg: Path,
                       diffs: list[dict],
                       extra_names: frozenset[str] = frozenset()):
    """Functions, source-line addresses and unmatched files named by the fixes."""
    functions, line_addresses, unmatched = {}, set(), set()
    for item in diffs:
        mapped = map_patch(dbg, item['diff'], extra_names)
        line_addresses |= mapped.line_addresses
        unmatched |= set(mapped.unmatched_files)
        functions.update({f.start: f for f in mapped.functions})
    return sorted(functions.values(),
                  key=lambda f: f.start), line_addresses, sorted(unmatched)


class _Anchors(NamedTuple):
    """Where the fix changed the code, on the affected and on the fixed side."""
    changed: set[int]
    isolated: set[int]
    unanchored: list[str]
    fixed_streams: list  # each counterpart with its own address space


def _changed_addresses(functions, decoded, fixed_streams) -> _Anchors:
    """Changed and isolated-change addresses of both builds' patched functions."""
    anchors = _Anchors(set(), set(), [], [])
    for function in functions:
        body = [i for i in decoded if function.start <= i.va < function.end]
        counterparts = fixed_streams.get(_base_name(function.name))
        if not body or not counterparts:
            anchors.unanchored.append(function.name)
            continue
        counterpart = _best_counterpart(body, counterparts)
        changed, isolated = changed_instruction_vas(body, counterpart)
        # The same alignment seen from the fixed side: the added guard or the
        # replaced operation, which is what the fixed form of the code is.
        fixed_changed, fixed_isolated = changed_instruction_vas(
            counterpart, body)
        anchors.changed.update(changed)
        anchors.isolated.update(isolated)
        anchors.fixed_streams.append(
            (counterpart, fixed_changed, fixed_isolated))
    return anchors


def _ranked_windows(decoded, changed, isolated, line_addresses) -> list[dict]:
    """Masked windows that cover changed code, best first (checks come later)."""
    offsets = [i.file_offset for i in decoded]
    best = {}

    def rank(candidate):
        return (-(candidate['isolated_instructions'] > 0),
                -candidate['changed_line_instructions'],
                -candidate['isolated_instructions'], -candidate['fixed_bytes'],
                candidate['va'])

    for pattern, offset, count in normalized_windows(decoded,
                                                     deduplicate=False):
        first = bisect_left(offsets, offset)
        window = decoded[first:first + count]
        anchored = sum(1 for i in window if i.va in changed)
        key = pattern.to_hex()
        if not anchored:
            continue
        candidate = {
            'hex':
                key,
            'length':
                len(pattern.data),
            'fixed_bytes':
                pattern.fixed,
            'file_offset':
                offset,
            'va':
                window[0].va,
            'changed_instructions':
                anchored,
            'isolated_instructions':
                sum(1 for i in window if i.va in isolated),
            'changed_line_instructions':
                sum(1 for i in window if i.va in line_addresses),
            '_pattern':
                pattern,
        }
        if key not in best or rank(candidate) < rank(best[key]):
            best[key] = candidate
    # Evidence of a real source edit ranks first: windows over an isolated
    # change, then source-line overlap. A larger count of merely *different*
    # instructions is register-allocation drift, not a better anchor.
    return sorted(best.values(), key=rank)


def _accept(ranked, limit, present_in, absent_from) -> tuple[list[dict], bool]:
    """Keep ranked windows found in every ``present_in`` region list and in no
    ``absent_from`` one, in ranking order (``limit`` 0 = no limit); the flag
    says more remained.

    Every scan for an absent window reads all negative code. A window that
    implies an absent window is absent too. Without a limit, screen shortest
    first. Skip a negative scan only when the containing pattern fixes every
    fixed byte of a previously excluded pattern at the corresponding offset.
    File offsets alone do not establish containment across different streams.
    With a limit, screen best-first and stop early.
    """
    # Thousands of windows are screened against the same regions.
    present_in = [Haystack(regions) for regions in present_in]
    absent_from = [Haystack(regions) for regions in absent_from]
    patterns = [item.pop('_pattern') for item in ranked]
    order = range(len(ranked))
    if not limit:
        order = sorted(order, key=lambda index: ranked[index]['length'])
    absent_spans: list[tuple[int, int, Pattern]] = []

    def implies_absent(pattern, start, end):
        for low, high, excluded in absent_spans:
            if not (start <= low and high <= end):
                continue
            delta = low - start
            if all(not mask or
                   (pattern.mask[delta + i] and pattern.data[delta + i] == byte)
                   for i, (
                       byte,
                       mask) in enumerate(zip(excluded.data, excluded.mask))):
                return True
        return False

    accepted = []
    for index in order:
        pattern, item = patterns[index], ranked[index]
        if not all(
                pattern.search(haystack, first_only=True)
                for haystack in present_in):
            continue
        start = item['file_offset']
        end = start + item['length']
        if not implies_absent(pattern, start, end):
            if any(
                    pattern.search(haystack, first_only=True)
                    for haystack in absent_from):
                continue
            absent_spans.append((start, end, pattern))
        if limit and len(accepted) >= limit:
            return [ranked[i] for i in accepted], True  # one more qualifies
        accepted.append(index)
    return [ranked[i] for i in sorted(accepted)], False


def mine_library(
    affected: Path,
    fixed_regions: list[tuple[int, bytes]],
    other_regions: list[list[tuple[int, bytes]]],
    control_regions: list[tuple[int, bytes]],
    dbg: Path,
    diffs: list[dict],
    fixed_streams_for,
    extra_names: frozenset[str] = frozenset(),
    limit: int = DEFAULT_CANDIDATE_LIMIT,
    negative_fixed_regions: list[tuple[int, bytes]] = ()
) -> dict:
    """Mine candidate windows for one affected shared object or static member.

    ``fixed_streams_for(names)`` returns :func:`function_streams` output for the
    fixed build. A window is only a candidate when it covers instructions that
    differ between the affected function and its fixed counterpart; a function
    with no counterpart yields nothing. At most ``limit`` candidates are
    returned (best first); ``candidates_truncated`` says when more exist.

    ``fixed_candidates`` are the mirror image: windows of the *fixed* code at
    the same edit, absent from the affected inputs and controls. They are
    diagnostic candidates, not a production veto for a vulnerable match.
    """
    functions, line_addresses, unmatched = _patched_functions(
        dbg, diffs, extra_names)
    result = {
        'library': affected.name,
        'functions': [f.name for f in functions],
        'unmatched_patch_files': unmatched,
        'candidates': [],
        'fixed_candidates': []
    }
    if not functions:
        result['reason'] = 'patch maps to no function in this build'
        return result
    try:
        decoded = disassemble(affected,
                              max_instructions=500000,
                              address_ranges=[
                                  (f.start, f.end) for f in functions
                              ])
    except UnsupportedBinary as exc:
        result['reason'] = f'cannot decode: {exc}'
        return result
    fixed_streams = fixed_streams_for({_base_name(f.name) for f in functions})
    anchors = _changed_addresses(functions, decoded, fixed_streams)
    result['unanchored_functions'] = anchors.unanchored

    ranked = _ranked_windows(decoded, anchors.changed, anchors.isolated,
                             line_addresses)
    # A window that is not stable across the other affected builds is a
    # version artefact, not the pre-fix code of this release line.
    result['candidates'], truncated = _accept(ranked, limit, other_regions,
                                              [fixed_regions, control_regions])
    if truncated:
        result['candidates_truncated'] = True
    for item in result['candidates']:
        item['other_affected_hits'] = len(other_regions)

    affected_regions = _regions(affected)
    fixed_ranked = []
    seen_fixed = set()
    for stream, changed, isolated in anchors.fixed_streams:
        for candidate in _ranked_windows(stream, changed, isolated, set()):
            if candidate['hex'] not in seen_fixed:
                seen_fixed.add(candidate['hex'])
                fixed_ranked.append(candidate)
    fixed_ranked.sort(key=lambda c: (-(c['isolated_instructions'] > 0), -c[
        'isolated_instructions'], -c['fixed_bytes'], c['va']))
    result['fixed_candidates'], fixed_truncated = _accept(
        fixed_ranked, limit, [fixed_regions], [
            affected_regions, *other_regions, control_regions,
            negative_fixed_regions
        ])
    if fixed_truncated:
        result['fixed_candidates_truncated'] = True
    return result


def _all_regions(paths) -> list[tuple[int, bytes]]:
    # Never concatenate bytes across independent executable ranges or files.
    regions = []
    for path in paths:
        try:
            regions.extend(_regions(path))
        except NoExecutableCode:
            continue  # legitimate data-only member of a static archive
    return regions


def _is_x86_64_relocatable(body: bytes) -> bool:
    """ELF64 little-endian x86-64 relocatable object (skips i386/x32 members)."""
    return (len(body) >= 20 and body[:4] == b'\x7fELF' and body[4] == 2 and
            body[5] == 1 and int.from_bytes(body[16:18], 'little') == 1 and
            int.from_bytes(body[18:20], 'little') == 62)


def extract_archive_objects(archive: Path,
                            destination: Path) -> list[tuple[str, Path]]:
    """Write the ELF members of a static library (``.a``) below *destination*.

    Returns ``(member name, path)`` pairs; names may repeat within a library.
    """
    if archive.stat().st_size > 512 * 1024 * 1024:
        raise CorpusError('static archive exceeds size limit')
    data = archive.read_bytes()
    folder = destination / hashlib.sha256(data).hexdigest()
    folder.mkdir(parents=True, exist_ok=True)
    members = []
    for index, (name, body) in enumerate(ar_entries(data)):
        if not _is_x86_64_relocatable(body):
            continue
        path = folder / f'{index:05d}-{Path(name).name}'
        if not path.is_file() or path.read_bytes() != body:
            path.write_bytes(body)
        members.append((name, path))
    return members


def archive_objects(
        snap: Snapshot,
        source: str,
        version: str,
        *,
        failures: list[dict] | None = None) -> list[tuple[str, Path]]:
    """Get relocatable objects; incomplete required inputs fail closed.

    An unrelated control archive can be skipped only with a recorded diagnostic.
    """
    members = []
    for name, binary_version in snap.binary_packages(source, version):
        if not name.endswith('-dev'):
            continue
        try:
            tree = snap.unpack(name, binary_version)
        except ArtifactUnavailable:
            continue
        for archive in sorted(tree.rglob('*.a')):
            if archive.is_file() and not archive.is_symlink():
                try:
                    members += extract_archive_objects(archive,
                                                       snap.cache / 'objects')
                except (CorpusError, OSError) as exc:
                    if failures is None:
                        raise CorpusError(f'{archive}: {exc}') from exc
                    failures.append({
                        'source': source,
                        'version': version,
                        'archive': str(archive),
                        'error': str(exc)
                    })
    return members


def mine_archive_members(
    affected: list[tuple[str, Path]],
    fixed: list[tuple[str, Path]],
    earlier: list[list[tuple[str, Path]]],
    control_regions: list[tuple[int, bytes]],
    diffs: list[dict],
    host_functions: frozenset[str] = frozenset(),
    limit: int = DEFAULT_CANDIDATE_LIMIT,
    extra_fixed: list[tuple[str, Path]] = (),
    extra_affected: list[tuple[str, Path]] = (),
    fixed_linked_regions: list[tuple[int, bytes]] = (),
    affected_linked_regions: list[tuple[int, bytes]] = ()
) -> list[dict]:
    """Mine the static-library form of a library: one result per patched member.

    A member is considered when it defines a function the fix names or one of
    ``host_functions`` (functions of the shared build that contain inlined
    patched code). The fixed
    counterpart is the member with the same name; the window must be absent
    from every fixed member and present in every earlier affected build.
    """
    patched = set(host_functions)
    for item in diffs:
        patched |= patched_function_names(item['diff'])
    fixed_by_name: dict[str, list[Path]] = {}
    for name, path in fixed:
        fixed_by_name.setdefault(name, []).append(path)
    # Absent from the counterpart and from every other fixed build as well.
    fixed_regions = [
        *_all_regions(path for _, path in [*fixed, *extra_fixed]),
        *fixed_linked_regions
    ]
    earlier_regions = [
        _all_regions(path for _, path in build) for build in earlier
    ]
    negative_fixed_regions = [
        *_all_regions(path for _, path in [*affected, *extra_affected]),
        *affected_linked_regions
    ]
    results = []
    for name, obj in affected:
        if not {_base_name(f.name) for f in function_ranges(obj)} & patched:
            continue
        counterparts = fixed_by_name.get(name, [])
        if not counterparts:
            results.append({
                'library': name,
                'reason': 'no fixed member with this name to control against'
            })
            continue

        def fixed_streams_for(names, _paths=counterparts):
            merged: dict[str, list[list]] = {}
            for path in _paths:
                for base, streams in function_streams(path, path,
                                                      names).items():
                    merged.setdefault(base, []).extend(streams)
            return merged

        mined = mine_library(obj,
                             fixed_regions,
                             earlier_regions,
                             control_regions,
                             obj,
                             diffs,
                             fixed_streams_for,
                             frozenset(host_functions),
                             limit,
                             negative_fixed_regions=negative_fixed_regions)
        mined['library'] = name
        mined['form'] = 'static'
        mined['affected_sha256'] = sha256_file(obj)
        mined['fixed_sha256'] = [sha256_file(p) for p in counterparts]
        results.append(mined)
    return results


def debug_for(snap: Snapshot, source: str, version: str,
              binary: Path) -> Path | None:
    """Debug file matching *binary*'s build ID: ``-dbgsym``, else debuginfod."""
    identifier = elf_build_id(binary)
    if identifier is None:
        return None
    for name, binary_version in snap.binary_packages(source, version):
        if not name.endswith('-dbgsym'):
            continue
        try:
            found = debug_file(snap.unpack(name, binary_version), identifier)
        except ArtifactUnavailable:
            continue  # no amd64 debug package for this variant
        if found:
            return found
    return snap.debuginfo(identifier)  # published debug info, by build ID


def _corpus(job: dict, cache: Path, source: str) -> Snapshot:
    if 'ubuntu_series' in job or 'ubuntu_snapshots' in job:
        from tools.ubuntu_corpus import UbuntuSnapshot

        return UbuntuSnapshot(cache, job['ubuntu_series'],
                              job['ubuntu_snapshots'],
                              {*CONTROL_SOURCES, source})
    return Snapshot(cache)


def _corpus_metadata(job: dict) -> dict:
    if 'ubuntu_series' in job:
        return {
            'distribution': 'ubuntu',
            'ubuntu_series': job['ubuntu_series'],
            'ubuntu_snapshots': sorted(set(job['ubuntu_snapshots']))
        }
    return {'distribution': 'debian'}


def mine(job: dict, cache: Path, *, snap=None, controls=None) -> dict:
    """Run one job: ``cve``, ``source``, ``affected``, ``fixed`` versions."""
    cve, source = job['cve'], job['source']
    if snap is None:
        snap = _corpus(job, cache, source)
    diffs = job.get('diffs') or fix_diffs(cve)
    if not diffs:
        return {'cve': cve, 'status': 'NO_FIX_DIFF'}
    affected_objects = library_binaries(snap, source, job['affected'])
    fixed_objects = library_binaries(snap, source, job['fixed'])
    extra_builds = [
        library_binaries(snap, source, version)
        for version in job.get('other_affected', [])
    ]
    # Scanner does not distinguish the original link form of an instruction.
    # Reject a candidate that also occurs in any fixed shared or archive form.
    affected_members = archive_objects(snap, source, job['affected'])
    fixed_members = archive_objects(snap, source, job['fixed'])
    extra_members = [
        archive_objects(snap, source, version)
        for version in job.get('other_affected', [])
    ]
    for form, before, after in (('shared', affected_objects, fixed_objects),
                                ('static', affected_members, fixed_members)):
        if before and not after:
            raise CorpusError(f'{source} {job["fixed"]}: no {form} code to '
                              'screen the masks against')
    fixed_shared_regions = _all_regions(fixed_objects)
    fixed_archive_regions = _all_regions(path for _, path in fixed_members)
    fixed_regions = [*fixed_shared_regions, *fixed_archive_regions]
    affected_shared_regions = _all_regions(
        [*affected_objects, *(p for build in extra_builds for p in build)])
    affected_archive_regions = _all_regions(
        path for _, path in
        [*affected_members, *(m for build in extra_members for m in build)])
    if controls is None:
        controls = collect_controls(snap, source)
    control_regions = controls.regions
    limit = job.get('max_candidates', DEFAULT_CANDIDATE_LIMIT)
    result = {
        **_corpus_metadata(job), 'cve': cve,
        'source': source,
        'affected_version': job['affected'],
        'fixed_version': job['fixed'],
        'other_affected': job.get('other_affected', []),
        'fix_references': [d['url'] for d in diffs],
        'libraries': [],
        'controls': controls.files,
        'control_failures': controls.failures
    }
    for obj in affected_objects:
        family = library_family(obj)
        dbg = debug_for(snap, source, job['affected'], obj)
        if dbg is None:
            result['libraries'].append({
                'library': obj.name,
                'reason': 'no debug symbols'
            })
            continue
        same = [p for p in fixed_objects if library_family(p) == family]
        fixed_debug = {p: debug_for(snap, source, job['fixed'], p) for p in same}
        if not same or not all(fixed_debug.values()):
            result['libraries'].append({
                'library': obj.name,
                'reason': 'no fixed-version build with debug symbols to '
                          'control against'
            })
            continue

        def fixed_streams_for(names, _debug=fixed_debug):
            merged: dict[str, list[list]] = {}
            for binary, debug in _debug.items():
                for base, streams in function_streams(binary, debug,
                                                      names).items():
                    merged.setdefault(base, []).extend(streams)
            return merged

        mined = mine_library(obj,
                             fixed_regions, [[
                                 r
                                 for p in build
                                 if library_family(p) == family
                                 for r in _regions(p)
                             ]
                                             for build in extra_builds],
                             control_regions,
                             dbg,
                             diffs,
                             fixed_streams_for,
                             limit=limit,
                             negative_fixed_regions=[
                                 *affected_shared_regions,
                                 *affected_archive_regions
                             ])
        mined['affected_sha256'] = sha256_file(obj)
        mined['fixed_sha256'] = [sha256_file(p) for p in same]
        result['libraries'].append(mined)
    if affected_members:
        result['libraries'] += mine_archive_members(
            affected_members,
            fixed_members,
            extra_members,
            control_regions,
            diffs,
            limit=limit,
            host_functions=frozenset(
                _base_name(name)
                for lib in result['libraries']
                for name in lib.get('functions', [])),
            fixed_linked_regions=fixed_shared_regions,
            affected_linked_regions=affected_shared_regions)
    result['status'] = ('CANDIDATES' if any(
        lib.get('candidates') for lib in result['libraries']) else 'NONE')
    return result


def select_cover(
    candidates: list[dict],
    variants: dict[str, list[tuple[int,
                                   bytes]]]) -> tuple[list[dict], list[str]]:
    """Greedy cover of the affected builds; not an exact minimum.

    Different compilers and releases compile the same vulnerable code
    differently, so one window rarely fits all builds. This is the greedy
    set cover of the builds (``variants``: name -> executable regions) by the
    candidate windows; ties keep the better-ranked (earlier) candidate. Returns
    the chosen candidates, each with the builds it matches in ``covers``, and
    the builds no candidate matches.
    """
    options = []
    seen = set()
    haystacks = {name: Haystack(r) for name, r in variants.items()}
    for rank, item in enumerate(candidates):
        if item['hex'] in seen:
            continue
        seen.add(item['hex'])
        pattern = Pattern.from_hex(item['hex'])
        covers = {
            name for name, haystack in haystacks.items()
            if pattern.search(haystack, first_only=True)
        }
        if covers:
            options.append((rank, item, covers))
    remaining, selected = set(variants), []
    while remaining:
        best = max(options,
                   key=lambda option: (len(option[2] & remaining), -option[0]),
                   default=None)
        if best is None or not best[2] & remaining:
            break
        _, item, covers = best
        selected.append({**item, 'covers': sorted(covers)})
        remaining -= covers
    return selected, sorted(remaining)


def build_regions(snap: Snapshot, source: str,
                  version: str) -> dict[str, list[tuple[int, bytes]]]:
    """Executable regions of one build in its shared and static forms."""
    return {
        'shared':
            _all_regions(library_binaries(snap, source, version)),
        'static':
            _all_regions(
                path for _, path in archive_objects(snap, source, version)),
    }


def mine_builds(job: dict, cache: Path) -> dict:
    """Mine several affected builds and pick patterns that cover all of them.

    ``job['affected_builds']`` lists source package versions that contain the
    vulnerable code, for example the releases built by different compilers.
    Each build is mined on its own; the result adds ``coverage`` with, per code
    form, the selected patterns, the builds they cover and the uncovered builds.
    """
    versions = job['affected_builds']
    if not versions or len(set(versions)) != len(versions):
        raise CorpusError('affected_builds must be nonempty and unique')
    snap = _corpus(job, cache, job['source'])
    if 'ubuntu_series' in job:
        for version in [*versions, job['fixed']]:
            snap.binary_packages(job['source'], version)
    controls = collect_controls(snap, job['source'])
    reports = {
        version:
            mine({
                **job, 'affected': version,
                'other_affected': []
            },
                 cache,
                 snap=snap,
                 controls=controls) for version in versions
    }
    result = {
        key: reports[versions[0]].get(key)
        for key in ('cve', 'source', 'fixed_version', 'fix_references')
    }
    result.update(_corpus_metadata(job))
    result['affected_builds'] = versions
    result['controls'] = controls.files
    result['control_failures'] = controls.failures
    result['seeds'] = reports
    regions = {
        version: build_regions(snap, job['source'], version)
        for version in versions
    }
    empty = [
        version for version, forms in regions.items()
        if not any(data for ranges in forms.values() for _, data in ranges)
    ]
    if empty:
        raise CorpusError('no code found for affected builds: ' +
                          ', '.join(empty))
    result['coverage'] = {}
    affected_ranges = [
        region for r in regions.values() for form_regions in r.values()
        for region in form_regions
    ]
    for form in ('shared', 'static'):
        # A fixed-form candidate must be absent from every affected build,
        # even though each seed is mined independently for set cover.
        for report in reports.values():
            for lib in report.get('libraries', []):
                if (lib.get('form') == 'static') == (form == 'static'):
                    if 'fixed_candidates' in lib:
                        lib['fixed_candidates'] = [
                            c for c in lib['fixed_candidates']
                            if not Pattern.from_hex(c['hex']).search(
                                affected_ranges, first_only=True)
                        ]
        candidates = [{
            **candidate, 'seed': version,
            'library': lib['library']
        }
                      for version, report in reports.items()
                      for lib in report.get('libraries', [])
                      if (lib.get('form') == 'static') == (form == 'static')
                      for candidate in lib.get('candidates', [])]
        present = {
            v: r[form]
            for v, r in regions.items()
            if any(data for _, data in r[form])
        }
        selected, uncovered = select_cover(candidates, present)
        result['coverage'][form] = {
            'builds': sorted(present),
            'missing_form': sorted(set(versions) - set(present)),
            'selected': selected,
            'uncovered': uncovered,
            'candidates': len(candidates)
        }
    result['status'] = ('CANDIDATES' if any(
        c['selected'] for c in result['coverage'].values()) else 'NONE')
    return result


def _variant_members(cache: Path, root: Path,
                     variant: dict) -> list[tuple[str, Path]]:
    """Objects of the archives one source-build variant produced."""
    members = []
    for archive in variant['archives']:
        path = root / archive['path']
        if sha256_file(path) != archive['sha256']:
            raise CorpusError(f'{path}: archive differs from the manifest')
        members += extract_archive_objects(path, cache / 'objects')
    return members


def mine_source_builds(job: dict, cache: Path) -> dict:
    """Mine builds made by ``tools.source_build`` with several compilers.

    ``job['source_builds']`` is the build manifest. Every affected build is
    paired with the fixed build of the *same* compiler and flags, so the two
    differ only by the patch. A candidate must be absent from every fixed build
    and from the unrelated corpus; the report's ``coverage`` greedily selects
    patterns that together match all affected builds.
    """
    from tools.source_build import validate_manifest
    manifest_path = Path(job['source_builds']).resolve()
    root = manifest_path.parent
    manifest, patch = validate_manifest(manifest_path, job['cve'])
    key = lambda v: (v['toolchain'], v['optimize'], v['position'])
    fixed = {key(v): v for v in manifest['variants'] if v['state'] == 'fixed'}
    affected = [v for v in manifest['variants'] if v['state'] == 'affected']
    if not affected or any(key(v) not in fixed for v in affected):
        raise CorpusError('every affected build needs a fixed counterpart')
    cve = job['cve']
    diffs = [{
        'url':
            'https://github.com/' + manifest['repository'] + '/commit/' +
            manifest['fix_commit'],
        'diff':
            patch
    }]
    source = job.get('source') or manifest['recipe']
    snap = _corpus(job, cache, source)
    controls = collect_controls(snap, source)
    control_regions = controls.regions
    limit = job.get('max_candidates', DEFAULT_CANDIDATE_LIMIT)
    members = {
        v['id']: _variant_members(cache, root, v) for v in manifest['variants']
    }
    if any(not objects for objects in members.values()):
        raise CorpusError('source build contains no supported archive objects')
    # Object files provide debug mapping; the linked hosts provide the final
    # discovery coverage, including relocation and linker relaxation effects.
    host_regions = {
        v['id']: _regions(root / v['host']['path']) for v in manifest['variants']
    }
    if any(not regions for regions in host_regions.values()):
        raise CorpusError(
            'source build contains a host without executable code')
    fixed_hosts = [r for v in fixed.values() for r in host_regions[v['id']]]
    affected_hosts = [r for v in affected for r in host_regions[v['id']]]
    candidates, variants, reports = [], {}, {}
    for build in affected:
        pair = fixed[key(build)]
        others = [
            m for v in fixed.values() if v is not pair for m in members[v['id']]
        ]
        found = mine_archive_members(members[build['id']],
                                     members[pair['id']], [],
                                     control_regions,
                                     diffs,
                                     limit=limit,
                                     extra_fixed=others,
                                     extra_affected=[
                                         m for v in affected if v is not build
                                         for m in members[v['id']]
                                     ],
                                     fixed_linked_regions=fixed_hosts,
                                     affected_linked_regions=affected_hosts)
        reports[build['id']] = found
        variants[build['id']] = host_regions[build['id']]
        candidates += [{
            **c, 'seed': build['id'],
            'library': lib['library']
        } for lib in found for c in lib.get('candidates', [])]
    selected, uncovered = select_cover(candidates, variants)
    return {
        'control_corpus': _corpus_metadata(job),
        'cve': cve,
        'recipe': manifest['recipe'],
        'affected_commit': manifest['affected_commit'],
        'fix_commit': manifest['fix_commit'],
        'fix_diff_sha256': manifest['fix_diff_sha256'],
        'build_manifest_sha256': sha256_file(manifest_path),
        'builds': sorted(variants),
        'controls': controls.files,
        'control_failures': controls.failures,
        'seeds': reports,
        'coverage': {
            'static': {
                'builds': sorted(variants),
                'selected': selected,
                'uncovered': uncovered,
                'candidates': len(candidates)
            }
        },
        'status': 'CANDIDATES' if selected else 'NONE'
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--job', type=Path, help='advanced JSON job')
    parser.add_argument('--cve')
    parser.add_argument('--source', help='source package name')
    parser.add_argument('--affected',
                        action='append',
                        help='affected source package version (repeatable)')
    parser.add_argument('--fixed', help='fixed source package version')
    parser.add_argument('--ubuntu-series', help='Ubuntu release codename')
    parser.add_argument('--ubuntu-snapshot',
                        action='append',
                        help='Ubuntu snapshot UTC timestamp (repeatable)')
    parser.add_argument('--source-builds',
                        type=Path,
                        help='source_build manifest.json')
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.job:
            if any(
                (args.cve, args.source, args.affected, args.fixed,
                 args.source_builds, args.ubuntu_series, args.ubuntu_snapshot)):
                parser.error(
                    '--job cannot be combined with direct input options')
            job = json.loads(args.job.read_text())
        elif args.source_builds:
            if args.affected or args.fixed:
                parser.error(
                    '--source-builds cannot be combined with package versions')
            manifest = json.loads(args.source_builds.read_text())
            job = {
                'cve': args.cve or manifest['cve'],
                'source_builds': str(args.source_builds)
            }
            if args.source:
                job['source'] = args.source
        elif args.cve and args.source and args.affected and args.fixed:
            job = {
                'cve': args.cve,
                'source': args.source,
                'affected_builds': args.affected,
                'fixed': args.fixed
            }
        else:
            parser.error(
                'provide --job, --source-builds, or --cve --source --affected --fixed'
            )
        if args.ubuntu_series or args.ubuntu_snapshot:
            if not (args.ubuntu_series and args.ubuntu_snapshot):
                parser.error(
                    '--ubuntu-series and --ubuntu-snapshot are required together'
                )
            job.update(ubuntu_series=args.ubuntu_series,
                       ubuntu_snapshots=args.ubuntu_snapshot)
        if ('ubuntu_series' in job) != ('ubuntu_snapshots' in job):
            raise ValueError(
                'ubuntu_series and ubuntu_snapshots are required together')
        outcome = (mine_source_builds if 'source_builds' in job else
                   mine_builds if 'affected_builds' in job else mine)(
                       job, args.cache)
        if outcome['status'] == 'CANDIDATES' and outcome.get('controls') == 0:
            raise CorpusError('no unrelated control code could be collected')
    except (CorpusError, UnsupportedBinary, OSError, ValueError, KeyError,
            TypeError, subprocess.SubprocessError) as exc:
        print(f'MASK MINING FAILED: {exc}', file=sys.stderr)
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(outcome, indent=2, sort_keys=True) + '\n')
    if 'coverage' in outcome:
        print(
            outcome['status'], outcome.get('cve'), {
                form: {
                    'selected': len(info['selected']),
                    'builds': len(info['builds']),
                    'uncovered': info['uncovered']
                } for form, info in outcome['coverage'].items()
            })
    else:
        print(outcome['status'], outcome.get('cve'),
              [(lib['library'], len(lib.get('candidates', [])))
               for lib in outcome.get('libraries', [])])
    return 0 if outcome['status'] == 'CANDIDATES' else 2


if __name__ == '__main__':
    sys.exit(main())
