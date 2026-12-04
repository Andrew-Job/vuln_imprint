#!/usr/bin/env python3
"""CVE-owned database record validation and deterministic release assembly.

CVE is the source unit. Each database record belongs to exactly one CVE and
is independently identified; test records never enter the production DB.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from factory.hashing import sha256_file
from factory.patterns import MIN_FIXED_BYTES, MIN_PATTERN_BYTES
from factory.signature_identity import (CHANNELS, CVE_ID, PLATFORM, RECORD_ID,
                                        cve_pack_records, is_supported_platform,
                                        record_sha256)
from factory.yara_engine import source_from_packs

HASH = re.compile(r'[0-9a-f]{64}\Z')
PROFILE_ID = 'linux-elf64-x86_64-sysv'
ENGINE = {
    'name': 'yara-x-capi',
    'version': '1.23.0',
    'serialized_rules_format': 'yara-x',
}
SOURCE_TYPES = ('manual', 'factory')
MAX_SOURCE_BYTES = 1 << 20
MAX_HEX_TEXT = 16384
ARTIFACTS = ('database.yarc', 'database.yar', 'index.json',
             'database-report.json')
NATIVE_TIMEOUT_SECONDS = 120


class ReleaseRejected(ValueError):
    pass


def write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + '\n')


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as e:
        raise ReleaseRejected(f'{path}: {e}') from e


# --- source records ------------------------------------------------------------


def _check_pattern_metadata(where: str, rules: list[dict]) -> None:
    """Check ids, declared sizes and minimum strength of every pattern.

    Hex syntax is already guaranteed by ``source_from_packs``.
    """
    ids = set()
    for rule in rules:
        rule_id = rule.get('id')
        if not isinstance(rule_id, str) or not rule_id or rule_id in ids:
            raise ReleaseRejected(f'{where}: duplicate/invalid pattern ID')
        ids.add(rule_id)
        text = rule['hex']
        if len(text) > MAX_HEX_TEXT:
            raise ReleaseRejected(f'{where}: invalid hex pattern')
        tokens = text.split()
        fixed = sum('?' not in token for token in tokens)
        if (type(rule.get('length')) is not int or
                type(rule.get('fixed_bytes')) is not int or
                rule['length'] != len(tokens) or rule['fixed_bytes'] != fixed):
            raise ReleaseRejected(
                f'{where}: pattern length/fixed_bytes mismatch')
        if fixed < MIN_FIXED_BYTES or len(tokens) < MIN_PATTERN_BYTES:
            raise ReleaseRejected(
                f'{where}: weak pattern, fixed bytes / length too short')


def validate_source_pack(pack: dict, rulefile: Path, *, packfile: Path) -> None:
    """Validate a CVE envelope, its records and its canonical YARA source."""
    try:
        records = cve_pack_records(pack)  # envelope, record IDs, channels
        expected_source = source_from_packs([pack])  # platform, rules, hex
    except (TypeError, ValueError, KeyError) as exc:
        raise ReleaseRejected(str(exc)) from exc
    cve = pack['cve']
    for record in records:
        where = f"{cve}/{record['record_id']}"
        if record.get('source_type') not in SOURCE_TYPES:
            raise ReleaseRejected(f'{where}: unknown source type')
        _check_pattern_metadata(where, record['rules'])
    if packfile.is_symlink() or rulefile.is_symlink():
        raise ReleaseRejected(
            f'{cve}: symlinked source files are not permitted')
    if not rulefile.is_file() or not rulefile.read_text(
            encoding='utf-8').strip():
        raise ReleaseRejected(f'{cve}: missing YARA source')
    if max(packfile.stat().st_size, rulefile.stat().st_size) > MAX_SOURCE_BYTES:
        raise ReleaseRejected(f'{cve}: oversized metadata/rules')
    if rulefile.read_text(encoding='utf-8').strip() != expected_source.strip():
        raise ReleaseRejected(
            f'{cve}: YARA source differs from canonical CVE records')


# --- assembly --------------------------------------------------------------------


def _record_rows(signatures: Path, catalog_cves: list[str],
                 channel: str) -> list[tuple[dict, str]]:
    """Index entry and YARA source for every record in the requested channel."""
    rows = []
    for cve in catalog_cves:
        pack_path = signatures / cve / 'pack.json'
        if not pack_path.is_file():
            continue  # research-only CVE: no machine record
        rule_path = signatures / cve / 'rules-exec.yar'
        pack = read_json(pack_path)
        pack_digest, rules_digest = sha256_file(pack_path), sha256_file(
            rule_path)
        for record in cve_pack_records(pack):
            if channel == 'production' and record['channel'] != 'production':
                continue
            rows.append(({
                'cve': cve,
                'record_id': record['record_id'],
                'record_sha256': record_sha256(record),
                'channel': record['channel'],
                'platform': record['platform'],
                'pattern_count': len(record['rules']),
                'pack_sha256': pack_digest,
                'rules_sha256': rules_digest,
            }, source_from_packs([{
                **pack, 'records': [record]
            }]).rstrip()))
    rows.sort(key=lambda row: (row[0]['cve'], row[0]['record_id']))
    return rows


def _compile_rules(scanner: Path, source: Path, compiled: Path) -> None:
    try:
        process = subprocess.run([
            str(scanner), 'compile', '--rules',
            str(source), '--output',
            str(compiled)
        ],
                                 capture_output=True,
                                 text=True,
                                 timeout=NATIVE_TIMEOUT_SECONDS,
                                 check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReleaseRejected('native YARA-X compilation failed') from exc
    if process.returncode or not compiled.is_file() or not compiled.stat(
    ).st_size:
        raise ReleaseRejected('native YARA-X compilation failed: ' +
                              process.stderr[:600])


def assemble_git_tree(signatures: Path,
                      out: Path,
                      scanner: Path,
                      *,
                      channel: str = 'production') -> dict:
    """Compile CVE-owned records from Git for the requested DB channel."""
    from scripts.check_cve_source_tree import check  # imports this module

    if channel not in CHANNELS:
        raise ReleaseRejected('database channel must be test or production')
    if signatures.is_symlink() or signatures.name != 'signatures':
        raise ReleaseRejected(
            'release source must be the Git signatures directory')
    root = signatures.resolve().parent
    if signatures.resolve() != root / 'signatures':
        raise ReleaseRejected('noncanonical Git signatures directory')
    check(root)  # validates every pack and global record-ID uniqueness
    if not scanner.is_file() or not scanner.stat().st_mode & 0o111:
        raise ReleaseRejected('native YARA-X scanner executable is required')
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise ReleaseRejected('refusing nonempty database output')

    catalog_cves = sorted(
        directory.name
        for directory in signatures.iterdir()
        if directory.is_dir() and CVE_ID.fullmatch(directory.name))
    rows = _record_rows(signatures, catalog_cves, channel)
    if not rows:
        raise ReleaseRejected(
            f'no {channel} database records in Git source tree')
    entries = [entry for entry, _ in rows]
    cves = sorted({entry['cve'] for entry in entries})
    counts = {
        'cve_count': len(cves),
        'record_count': len(entries),
        'pattern_count': sum(entry['pattern_count'] for entry in entries),
    }

    with TemporaryDirectory(prefix='vulnimprint-assemble-') as temporary:
        work = Path(temporary)
        (work / 'database.yar').write_text(
            '\n'.join(source for _, source in rows) + '\n', encoding='utf-8')
        _compile_rules(scanner, work / 'database.yar', work / 'database.yarc')
        write_json(
            work / 'index.json', {
                'schema_version':
                    2,
                'name':
                    'VulnImprint DB',
                'channel':
                    channel,
                'profile':
                    PLATFORM,
                **counts,
                'source_cves':
                    catalog_cves,
                'excluded_from_channel_cves':
                    sorted(set(catalog_cves) - set(cves)),
                'entries':
                    entries,
            })
        write_json(work / 'database-report.json', {
            'schema_version': 1,
            'channel': channel,
            **counts,
            'records': entries,
        })
        digests = {name: sha256_file(work / name) for name in ARTIFACTS}
        write_json(
            work / 'manifest.json', {
                'schema_version': 3,
                'artifacts': digests,
                'profile': PROFILE_ID,
                'channel': channel,
                'cve_count': counts['cve_count'],
                'record_count': counts['record_count'],
                'engine': ENGINE,
            })
        (work / 'SHA256SUMS').write_text(''.join(
            f'{digest}  {name}\n' for name, digest in sorted(digests.items())),
                                         encoding='utf-8')
        verify_release(work, scanner=scanner)
        out.mkdir(parents=True, exist_ok=True)
        for name in (*ARTIFACTS, 'manifest.json', 'SHA256SUMS'):
            shutil.copy2(work / name, out / name)
    return {
        'status': 'PASS',
        'channel': channel,
        'cve_count': counts['cve_count'],
        'record_count': counts['record_count'],
        'source_cve_count': len(catalog_cves),
        'output': str(out)
    }


# --- verification ----------------------------------------------------------------


def _verify_manifest(directory: Path) -> dict:
    manifest = read_json(directory / 'manifest.json')
    if (manifest.get('schema_version') != 3 or
            not isinstance(manifest.get('artifacts'), dict) or
            manifest.get('channel') not in CHANNELS):
        raise ReleaseRejected('invalid DB manifest schema or channel')
    if (manifest.get('profile') != PROFILE_ID or
            manifest.get('engine') != ENGINE):
        raise ReleaseRejected('DB engine or platform profile mismatch')
    if set(manifest['artifacts']) != set(ARTIFACTS):
        raise ReleaseRejected('incomplete release manifest')
    for name, digest in manifest['artifacts'].items():
        if not HASH.fullmatch(str(digest)) or sha256_file(
                directory / name) != digest:
            raise ReleaseRejected('release digest mismatch: ' + name)
    observed = {}
    try:
        for line in (directory /
                     'SHA256SUMS').read_text(encoding='utf-8').splitlines():
            digest, separator, name = line.partition('  ')
            if not separator or name in observed or not HASH.fullmatch(digest):
                raise ReleaseRejected('invalid or repeated SHA256SUMS entry')
            observed[name] = digest
    except OSError as exc:
        raise ReleaseRejected('missing SHA256SUMS') from exc
    if observed != manifest['artifacts']:
        raise ReleaseRejected('SHA256SUMS does not match DB manifest')
    return manifest


def _verify_entry(entry: object, manifest_channel: str) -> tuple[str, str, int]:
    """Validate one index entry; returns (cve, record_id, pattern_count)."""
    if not isinstance(entry, dict):
        raise ReleaseRejected('malformed database record index entry')
    cve, record_id, channel = (entry.get('cve'), entry.get('record_id'),
                               entry.get('channel'))
    if (not isinstance(cve, str) or not CVE_ID.fullmatch(cve) or
            not isinstance(record_id, str) or
            not RECORD_ID.fullmatch(record_id) or channel not in CHANNELS or
        (manifest_channel == 'production' and channel != 'production')):
        raise ReleaseRejected('invalid CVE/record identity or channel')
    for field in ('record_sha256', 'pack_sha256', 'rules_sha256'):
        digest = entry.get(field)
        if not isinstance(digest, str) or not HASH.fullmatch(digest):
            raise ReleaseRejected('invalid source provenance digest')
    count = entry.get('pattern_count')
    if type(count) is not int or count < 1:
        raise ReleaseRejected('invalid per-record pattern count')
    if not is_supported_platform(entry.get('platform')):
        raise ReleaseRejected('unsupported record platform')
    return cve, record_id, count


def _verify_index(directory: Path, manifest: dict) -> tuple[dict, set[str]]:
    index = read_json(directory / 'index.json')
    if (index.get('schema_version') != 2 or
            index.get('channel') != manifest['channel'] or
            index.get('profile') != PLATFORM):
        raise ReleaseRejected(
            'unsupported DB index version, channel or binary profile')
    entries = index.get('entries')
    if not isinstance(entries, list) or not entries:
        raise ReleaseRejected('database has no records')
    record_ids, cves, pattern_total = set(), set(), 0
    for entry in entries:
        cve, record_id, count = _verify_entry(entry, manifest['channel'])
        if record_id in record_ids:
            raise ReleaseRejected('duplicate database record ID')
        record_ids.add(record_id)
        cves.add(cve)
        pattern_total += count
    if (len(entries) != index.get('record_count') or
            len(cves) != index.get('cve_count') or
            pattern_total != index.get('pattern_count') or
            len(cves) != manifest.get('cve_count') or
            len(entries) != manifest.get('record_count')):
        raise ReleaseRejected('database record/CVE/pattern accounting mismatch')
    if entries != sorted(entries,
                         key=lambda row: (row['cve'], row['record_id'])):
        raise ReleaseRejected(
            'database records must be sorted by CVE and record ID')
    return index, cves


def _verify_report_and_catalog(directory: Path, index: dict,
                               cves: set[str]) -> None:
    report = read_json(directory / 'database-report.json')
    if (report.get('schema_version') != 1 or
            report.get('channel') != index['channel'] or
            report.get('cve_count') != index['cve_count'] or
            report.get('record_count') != index['record_count'] or
            report.get('pattern_count') != index['pattern_count'] or
            report.get('records') != index['entries']):
        raise ReleaseRejected('database report and index disagree')
    catalog = index.get('source_cves')
    excluded = index.get('excluded_from_channel_cves')
    if catalog is None and excluded is None:
        return
    if (not isinstance(catalog, list) or catalog != sorted(set(catalog)) or
            not isinstance(excluded, list) or
            excluded != sorted(set(excluded)) or
            any(not isinstance(cve, str) or not CVE_ID.fullmatch(cve)
                for cve in catalog) or
            excluded != sorted(set(catalog) - cves) or
            not cves <= set(catalog)):
        raise ReleaseRejected(
            'source CVE catalog disagrees with released records')


def _verify_native(directory: Path, scanner: Path, index: dict) -> None:
    try:
        completed = subprocess.run([
            str(scanner), 'verify', '--compiled',
            str(directory / 'database.yarc')
        ],
                                   capture_output=True,
                                   text=True,
                                   timeout=30)
        if completed.returncode != 0:
            raise ReleaseRejected(
                'native YARA-X could not load compiled database')
        native = json.loads(completed.stdout)
        if native.get('engine') != 'yara-x' or native.get(
                'rules') != index['record_count']:
            raise ReleaseRejected('native rule count and DB index differ')
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        raise ReleaseRejected('native YARA-X DB verification failed') from exc


def verify_release(directory: Path, *, scanner: Path | None = None) -> dict:
    """Verify database source, index, manifest and native compiled rule counts."""
    manifest = _verify_manifest(directory)
    index, cves = _verify_index(directory, manifest)
    _verify_report_and_catalog(directory, index, cves)
    if scanner is not None:
        _verify_native(directory, scanner, index)
    return {
        'status': 'PASS',
        'channel': index['channel'],
        'cve_count': index['cve_count'],
        'record_count': index['record_count']
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest='cmd', required=True)
    assemble = sub.add_parser('assemble')
    assemble.add_argument('--signatures', type=Path, required=True)
    assemble.add_argument('--output', type=Path, required=True)
    assemble.add_argument('--scanner', type=Path, required=True)
    assemble.add_argument('--channel',
                          choices=('test', 'production'),
                          default='production')
    v = sub.add_parser('verify')
    v.add_argument('--database', type=Path, required=True)
    v.add_argument('--scanner', type=Path)
    a = p.parse_args(argv)
    try:
        if a.cmd == 'assemble':
            out = assemble_git_tree(a.signatures,
                                    a.output,
                                    a.scanner,
                                    channel=a.channel)
        else:
            out = verify_release(a.database, scanner=a.scanner)
    except (ReleaseRejected, OSError, subprocess.TimeoutExpired) as err:
        print('RELEASE BLOCKED:', err, file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
