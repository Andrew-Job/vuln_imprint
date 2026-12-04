#!/usr/bin/env python3
"""Derive CVE machine-code masks from affected/fixed Debian binary pairs.

Pipeline (all inputs are immutable, hash-pinned snapshot.debian.org files):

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
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.elffile import ELFFile

from factory.disasm import disassemble, normalized_windows
from factory.elf import ELF, UnsupportedBinary
from factory.hashing import sha256_file
from factory.signature_identity import CVE_ID
from tools.debian_corpus import CorpusError, Snapshot
from tools.patch_map import function_ranges, map_patch

# HTTPS only: no file:, ftp: or other handlers are installed.
_OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler())
_PULL = re.compile(r'https://github\.com/([\w.-]+)/([\w.-]+)/pull/(\d+)\Z')
_COMMIT = re.compile(
    r'https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})\Z')
MAX_DIFF_BYTES = 8 << 20
# Unrelated controls: binary packages of *other* source packages.
CONTROL_SOURCES = ('zlib', 'libpng1.6', 'openssl', 'libxml2', 'sqlite3',
                   'xz-utils', 'zstd', 'bzip2', 'pcre2', 'freetype',
                   'libjpeg-turbo', 'tiff', 'curl', 'expat', 'c-ares',
                   'libssh2', 'nettle', 'gnutls28', 'brotli', 'lz4', 'libwebp',
                   'libidn2', 'libyaml', 'jansson', 'lcms2', 'cjson',
                   'libunistring', 'libgcrypt20', 'libgpg-error', 'mbedtls')
_LIB_BINARY = re.compile(r'(?:lib[a-z0-9+.-]*\d[a-z0-9+.-]*|zlib1g)\Z')
_SKIP_BINARY = re.compile(r'(-dev|-dbg|-dbgsym|-udeb|-doc|-bin|-tools)\Z')


@dataclass(frozen=True)
class Library:
    path: Path
    sha256: str
    label: str  # affected | fixed | unrelated
    origin: str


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
    found = []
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
            continue
        found.append({'url': url, 'diff': proc.stdout})
    return found


def shared_objects(tree: Path) -> list[Path]:
    """Real (non-symlink) ELF shared objects below *tree*."""
    result = []
    for path in sorted(Path(tree).rglob('*.so*')):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            ELF(path)  # validates class/machine/layout; rejects i386, ARM...
        except UnsupportedBinary:
            continue
        result.append(path)
    return result


def build_id(path: Path) -> str | None:
    with Path(path).open('rb') as stream:
        section = ELFFile(stream).get_section_by_name('.note.gnu.build-id')
        if section is None:
            return None
        for note in section.iter_notes():
            return note['n_desc']
    return None


def library_family(path: Path) -> str:
    """Name without the version suffix: libxml2.so.16.1.4 -> libxml2.so."""
    return path.name.split('.so')[0] + '.so'


def debug_file(dbg_tree: Path, identifier: str) -> Path | None:
    path = (Path(dbg_tree) / 'usr/lib/debug/.build-id' / identifier[:2] /
            (identifier[2:] + '.debug'))
    return path if path.is_file() else None


def library_binaries(snap: Snapshot, source: str, version: str) -> list[Path]:
    """Unpack the runtime library packages of one source version."""
    names = [
        n for n in snap.binary_packages(source, version)
        if _LIB_BINARY.fullmatch(n) and not _SKIP_BINARY.search(n)
    ]
    objects = []
    for name in names:
        try:
            objects.extend(shared_objects(snap.unpack(name, version)))
        except CorpusError:
            continue
    return objects


def control_libraries(snap: Snapshot, exclude_source: str) -> list[Library]:
    controls = []
    for source in CONTROL_SOURCES:
        if source == exclude_source:
            continue
        try:
            version = snap.versions(source)[-1]
            for path in library_binaries(snap, source, version):
                controls.append(
                    Library(path, sha256_file(path), 'unrelated',
                            f'debian:{source}/{version}/{path.name}'))
        except (CorpusError, KeyError, OSError):
            continue
    return controls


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


def changed_instruction_vas(affected: list, fixed: list) -> set[int]:
    """Addresses of affected instructions that the fix changed.

    Instructions are compared by their relocation-normalised encoding, so a
    different call target or RIP displacement is not a change. A pure
    insertion in the fixed code (the typical missing guard) has no affected
    counterpart; the instructions on both sides of the insertion point are the
    anchor, because that is where the pre-fix code lacks the new check.
    """
    left = [i.normalized.to_hex() for i in affected]
    right = [i.normalized.to_hex() for i in fixed]
    changed: set[int] = set()
    matcher = difflib.SequenceMatcher(None, left, right, autojunk=False)
    for tag, a0, a1, _b0, _b1 in matcher.get_opcodes():
        if tag in ('replace', 'delete'):
            changed.update(i.va for i in affected[a0:a1])
        elif tag == 'insert':
            changed.update(i.va for i in affected[max(a0 - 1, 0):a0 + 1])
    return changed


def _best_counterpart(body: list, candidates: list[list]) -> list:
    """The fixed clone of a function most similar to the affected body."""
    left = [i.normalized.to_hex() for i in body]
    return max(
        candidates,
        key=lambda stream: difflib.SequenceMatcher(
            None, left, [i.normalized.to_hex()
                         for i in stream], autojunk=False).ratio())


def _patched_functions(dbg: Path, diffs: list[dict]):
    """Functions, source-line addresses and unmatched files named by the fixes."""
    functions, line_addresses, unmatched = {}, set(), set()
    for item in diffs:
        mapped = map_patch(dbg, item['diff'])
        line_addresses |= mapped.line_addresses
        unmatched |= set(mapped.unmatched_files)
        functions.update({f.start: f for f in mapped.functions})
    return sorted(functions.values(),
                  key=lambda f: f.start), line_addresses, sorted(unmatched)


def _changed_addresses(functions, decoded, fixed_streams):
    """Addresses the fix changed, and functions with no fixed counterpart."""
    changed: set[int] = set()
    unanchored = []
    for function in functions:
        body = [i for i in decoded if function.start <= i.va < function.end]
        counterparts = fixed_streams.get(_base_name(function.name))
        if not body or not counterparts:
            unanchored.append(function.name)
            continue
        changed |= changed_instruction_vas(
            body, _best_counterpart(body, counterparts))
    return changed, unanchored


def mine_library(affected: Path, fixed: list[Path], other_affected: list[Path],
                 control_regions: list[tuple[int, bytes]], dbg: Path,
                 diffs: list[dict], fixed_streams_for) -> dict:
    """Mine candidate windows for one affected shared object.

    ``fixed_streams_for(names)`` returns :func:`function_streams` output for the
    fixed build. A window is only a candidate when it covers instructions that
    differ between the affected function and its fixed counterpart; a function
    with no counterpart yields nothing.
    """
    functions, line_addresses, unmatched = _patched_functions(dbg, diffs)
    result = {
        'library': affected.name,
        'functions': [f.name for f in functions],
        'unmatched_patch_files': unmatched,
        'candidates': []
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
    changed, result['unanchored_functions'] = _changed_addresses(
        functions, decoded, fixed_streams)

    offsets = [i.file_offset for i in decoded]
    fixed_regions = [r for p in fixed for r in _regions(p)]
    other_regions = [_regions(p) for p in other_affected]
    seen = set()
    for pattern, offset, count in normalized_windows(decoded):
        first = bisect_left(offsets, offset)
        window = decoded[first:first + count]
        anchored = sum(1 for i in window if i.va in changed)
        key = pattern.to_hex()
        if not anchored or key in seen:
            continue
        seen.add(key)
        if pattern.search(fixed_regions) or pattern.search(control_regions):
            continue
        # A window that is not stable across the other affected builds is a
        # version artefact, not the pre-fix code of this release line.
        stable = sum(1 for regions in other_regions if pattern.search(regions))
        if stable != len(other_regions):
            continue
        result['candidates'].append({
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
            'changed_line_instructions':
                sum(1 for i in window if i.va in line_addresses),
            'other_affected_hits':
                stable,
        })
    # Source-line overlap ranks first: instruction diffs between two builds
    # cascade through register allocation, so a *higher* count of differing
    # instructions is evidence of drift, not of a better anchor.
    result['candidates'].sort(key=lambda c: (-c['other_affected_hits'], -c[
        'changed_line_instructions'], -c['changed_instructions'], -c[
            'fixed_bytes'], c['va']))
    return result


def debug_for(snap: Snapshot, source: str, version: str,
              binary: Path) -> Path | None:
    """Debug-symbol file (from ``-dbgsym``) matching *binary*'s build ID."""
    identifier = build_id(binary)
    if identifier is None:
        return None
    for name in snap.binary_packages(source, version):
        if not name.endswith('-dbgsym'):
            continue
        try:
            found = debug_file(snap.unpack(name, version), identifier)
        except CorpusError:
            continue  # no amd64 debug package for this variant
        if found:
            return found
    return None


def mine(job: dict, cache: Path) -> dict:
    """Run one job: ``cve``, ``source``, ``affected``, ``fixed`` versions."""
    snap = Snapshot(cache)
    cve, source = job['cve'], job['source']
    diffs = job.get('diffs') or fix_diffs(cve)
    if not diffs:
        return {'cve': cve, 'status': 'NO_FIX_DIFF'}
    affected_objects = library_binaries(snap, source, job['affected'])
    fixed_objects = library_binaries(snap, source, job['fixed'])
    extra = [
        obj for version in job.get('other_affected', [])
        for obj in library_binaries(snap, source, version)
    ]
    controls = control_libraries(snap, source)
    control_regions = [r for c in controls for r in _regions(c.path)]
    result = {
        'cve': cve,
        'source': source,
        'affected_version': job['affected'],
        'fixed_version': job['fixed'],
        'other_affected': job.get('other_affected', []),
        'fix_references': [d['url'] for d in diffs],
        'libraries': [],
        'controls': len(controls)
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

        mined = mine_library(obj, same,
                             [p for p in extra if library_family(p) == family],
                             control_regions, dbg, diffs, fixed_streams_for)
        mined['affected_sha256'] = sha256_file(obj)
        mined['fixed_sha256'] = [sha256_file(p) for p in same]
        result['libraries'].append(mined)
    result['status'] = ('CANDIDATES' if any(
        lib.get('candidates') for lib in result['libraries']) else 'NONE')
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--job', type=Path, required=True)
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    job = json.loads(args.job.read_text())
    outcome = mine(job, args.cache)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(outcome, indent=2, sort_keys=True) + '\n')
    print(outcome['status'], outcome.get('cve'),
          [(lib['library'], len(lib.get('candidates', [])))
           for lib in outcome.get('libraries', [])])
    return 0 if outcome['status'] == 'CANDIDATES' else 2


if __name__ == '__main__':
    sys.exit(main())
