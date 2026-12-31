#!/usr/bin/env python3
"""Screen CVE byte masks against SHA-pinned ELF64-x86-64 control binaries.

A reference byte matcher is used for quick candidate screening, not as a
replacement for YARA-X or a claim of production acceptance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

from factory.hashing import sha256_file
from factory.patterns import Pattern
from factory.signature_identity import CVE_ID
from tools.manual_rules import analyze_hex, normalized_hex

_HASH = re.compile(r'[a-f0-9]{64}\Z')
_LABELS = {'affected', 'fixed', 'backport', 'unrelated'}


class SampleError(ValueError):
    pass


def _executable_regions(path: Path) -> list[tuple[int, bytes]]:
    # The Factory's view of what the native Scanner scans: executable sections
    # of objects, PF_X PT_LOAD pages of linked images. No second ELF parser.
    from factory.elf import ELF, UnsupportedBinary
    try:
        return ELF(path).executable_ranges()
    except UnsupportedBinary as exc:
        raise SampleError(
            f'{path}: expected little-endian x86-64 ELF64: {exc}') from exc


class RuleGroup(NamedTuple):
    record_id: str | None
    vulnerable: list[Pattern]
    fixed: list[Pattern]


def _patterns(args) -> tuple[str, list[RuleGroup]]:
    if args.pack:
        from tools.production_db import validate_source_pack
        pack_path = args.pack
        pack = json.loads(pack_path.read_text(encoding='utf-8'))
        if pack.get('cve') != args.cve:
            raise SampleError('pack CVE differs from requested CVE')
        if args.fixed_hex:
            raise SampleError('--fixed-hex requires --hex, not --pack')
        validate_source_pack(pack,
                             pack_path.parent / 'rules-exec.yar',
                             packfile=pack_path)
        return ('existing-cve-pack', [
            RuleGroup(
                record['record_id'],
                [Pattern.from_hex(rule['hex'])
                 for rule in record['rules']], [
                     Pattern.from_hex(rule['hex'])
                     for rule in record.get('fixed_rules', [])
                 ])
            for record in pack['records']
        ])
    strings = [normalized_hex(x) for x in args.hex]
    fixed_strings = [normalized_hex(x) for x in args.fixed_hex or []]
    if not strings:
        raise SampleError('supply --hex (repeatable) or --pack')
    for string in strings + fixed_strings:
        length, fixed = analyze_hex(string)
        if length < 28 or fixed < 24:
            raise SampleError(
                'each mask requires >=28 bytes and >=24 fixed bytes')
    return ('proposed-hex', [
        RuleGroup(None, [Pattern.from_hex(x) for x in strings],
                  [Pattern.from_hex(x) for x in fixed_strings])
    ])


def evaluate(cve: str,
             manifest: Path,
             groups: list[RuleGroup],
             origin: str,
             *,
             scanner: Path | None = None,
             database: Path | None = None) -> dict:
    if (scanner is None) != (database is None):
        raise SampleError(
            'both native scanner and compiled database are required')
    if scanner is not None and any(group.record_id is None for group in groups):
        raise SampleError('native comparison requires canonical pack records')
    patterns = [p for group in groups for p in group.vulnerable]
    fixed_patterns = [p for group in groups for p in group.fixed]
    if not CVE_ID.fullmatch(cve):
        raise SampleError('invalid CVE ID')
    specification = json.loads(manifest.read_text(encoding='utf-8'))
    if specification.get('schema_version') != 1 or specification.get(
            'cve') != cve:
        raise SampleError('invalid sample manifest schema or CVE')
    entries = specification.get('samples')
    if not isinstance(entries, list) or not entries:
        raise SampleError('sample manifest is empty')
    counts = {key: 0 for key in _LABELS}
    seen_ids = set()
    seen_digests = set()
    results = []
    for item in entries:
        if not isinstance(item, dict):
            raise SampleError('sample entry must be an object')
        sid, label, digest = (item.get(x) for x in ('id', 'label', 'sha256'))
        if not isinstance(sid, str) or not sid or sid in seen_ids:
            raise SampleError(f'invalid/duplicate sample id: {sid}')
        if label not in _LABELS:
            raise SampleError(f'{sid}: unsupported ground-truth label')
        if not isinstance(digest, str) or not _HASH.fullmatch(digest):
            raise SampleError(f'{sid}: invalid pinned sha256')
        if digest in seen_digests:
            raise SampleError(
                f'{sid}: repeated binary digest is not a new sample')
        if not item.get('label_basis') or not item.get('origin'):
            raise SampleError(f'{sid}: origin and ground-truth basis required')
        name = item.get('path')
        if not isinstance(name, str) or not name:
            raise SampleError(f'{sid}: missing binary path')
        path = Path(name).expanduser()
        if not path.is_absolute():
            path = manifest.resolve().parent / path
        if not path.is_file() or path.is_symlink():
            raise SampleError(f'{sid}: binary missing or symlink: {path}')
        with path.open('rb') as stream:
            actual = hashlib.file_digest(stream, 'sha256').hexdigest()
        if actual != digest:
            raise SampleError(f'{sid}: SHA-256 mismatch')
        regions = _executable_regions(path)
        hit_details = []
        fixed_hits = 0
        raw_fixed_matches = []
        pattern_base = 0
        for group in groups:
            for region in regions:
                region_fixed_hits = 0
                for index, pattern in enumerate(group.fixed):
                    for offset in pattern.search([region]):
                        region_fixed_hits += 1
                        raw_fixed_matches.append({
                            'record_id': group.record_id,
                            'pattern': f'f{index}',
                            'file_offset': offset
                        })
                fixed_hits += region_fixed_hits
                # The native scanner evaluates each record independently
                # within each executable range.
                if region_fixed_hits:
                    continue
                for index, pattern in enumerate(group.vulnerable):
                    for offset in pattern.search([region]):
                        hit = {
                            'pattern_index': pattern_base + index,
                            'file_offset': offset
                        }
                        if group.record_id is not None:
                            hit['record_id'] = group.record_id
                            hit['pattern'] = f'v{index}'
                            hit['length'] = len(pattern.data)
                        hit_details.append(hit)
            pattern_base += len(group.vulnerable)
        hit_details.sort(key=lambda h: (h['file_offset'], h['pattern_index']))
        expected = label == 'affected'
        observed = bool(hit_details)
        counts[label] += 1
        seen_ids.add(sid)
        seen_digests.add(digest)
        result = {
            'id': sid,
            'label': label,
            'sha256': digest,
            'matched': observed,
            'expected_match': expected,
            'passed': observed == expected,
            'matches': hit_details,
            'fixed_form_hits': fixed_hits,
            'fixed_matches': raw_fixed_matches,
        }
        if scanner is not None:
            actual_hits = native_matches(scanner, database, path, cve)
            reference_hits = {(hit['record_id'], hit['pattern'],
                               hit['file_offset'], hit['length'])
                              for hit in hit_details}
            result['native_matches'] = sorted(actual_hits)
            result['native_agrees'] = actual_hits == reference_hits
            result['passed'] = result['passed'] and result['native_agrees']
        results.append(result)
    if not counts['affected'] or not counts['fixed'] or not counts['unrelated']:
        raise SampleError('affected, fixed and unrelated controls are required')
    # A preliminary screen need not have a large corpus, but never silently
    # presents a positive-only set as a successful discriminating signature.
    passed = all(item['passed'] for item in results)
    return {
        'schema_version':
            1,
        'cve':
            cve,
        'method':
            'reference-match/executable-ELF-ranges',
        'source':
            origin,
        'status': ('PASS_NATIVE' if passed else 'FAIL_NATIVE')
                  if scanner is not None else
                  ('PASS_PRELIMINARY' if passed else 'FAIL_PRELIMINARY'),
        'native_yara_x_executed':
            scanner is not None,
        'production_admission':
            False,
        'counts':
            dict(sorted(counts.items())),
        'pattern_count':
            len(patterns),
        'fixed_pattern_count':
            len(fixed_patterns),
        'patterns_sha256':
            hashlib.sha256('\n'.join(
                p.to_hex() for p in patterns).encode('ascii')).hexdigest(),
        'rules_sha256':
            hashlib.sha256(
                json.dumps([{
                    'record_id': group.record_id,
                    'rules': [p.to_hex() for p in group.vulnerable],
                    'fixed_rules': [p.to_hex() for p in group.fixed]
                } for group in groups],
                           sort_keys=True,
                           separators=(',', ':')).encode('ascii')).hexdigest(),
        'results':
            results,
    }


def native_matches(scanner: Path, database: Path, path: Path, cve: str) -> set:
    """Compare exact native record, pattern, offset and length; fail closed."""
    command = [
        str(scanner.resolve()), 'scan', '--compiled',
        str(database.resolve()), '--json',
        str(path.resolve())
    ]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if proc.returncode:
        raise SampleError(
            f'{path}: native scanner failed: {proc.stderr[-2000:]}')
    report = json.loads(proc.stdout)
    if (report.get('schema') != 'vulnimprint.scan.yarax.v2' or
            report.get('engine') != 'yara-x' or report.get('errors') != 0 or
            report.get('db_sha256') != sha256_file(database) or
            report.get('truncated_files') != 0 or
            len(report.get('results', [])) != 1 or
            report['results'][0].get('error') is not None):
        raise SampleError(f'{path}: incomplete or invalid native scan')
    hits = [hit for hit in report['results'][0]['matches'] if hit['cve'] == cve]
    if any(hit['executable'] is not True for hit in hits):
        raise SampleError(
            f'{path}: native executable-only scan returned data matches')
    return {(hit['record_id'], hit['pattern'].lstrip('$'),
             int(hit['file_offset'], 16), hit['length']) for hit in hits}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cve', required=True)
    parser.add_argument('--samples', required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--hex',
                       action='append',
                       help='candidate byte mask; repeat for variants')
    group.add_argument('--pack',
                       type=Path,
                       help='CVE pack.json and adjacent canonical YARA rules')
    parser.add_argument('--fixed-hex',
                        action='append',
                        help='pattern of the fixed code (with --hex)')
    parser.add_argument('--scanner',
                        type=Path,
                        help='native Scanner for exact comparison')
    parser.add_argument(
        '--database',
        type=Path,
        help='optional compiled DB; otherwise compile the pack with --scanner')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        source, groups = _patterns(args)
        if args.scanner and not args.database:
            if not args.pack:
                raise SampleError('native comparison requires --pack')
            from tools.production_db import compile_rules
            with TemporaryDirectory(prefix='vulnimprint-sample-') as tmp:
                database = Path(tmp) / 'candidate.yarc'
                compile_rules(args.scanner.resolve(),
                              args.pack.parent / 'rules-exec.yar', database)
                result = evaluate(args.cve,
                                  args.samples,
                                  groups,
                                  source,
                                  scanner=args.scanner,
                                  database=database)
        else:
            result = evaluate(args.cve,
                              args.samples,
                              groups,
                              source,
                              scanner=args.scanner,
                              database=args.database)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) +
                               '\n',
                               encoding='utf-8')
        print(
            json.dumps(
                {
                    'cve': args.cve,
                    'status': result['status'],
                    'results': len(result['results']),
                    'report': str(args.output)
                },
                sort_keys=True))
        return 0 if result['status'] in ('PASS_PRELIMINARY',
                                         'PASS_NATIVE') else 2
    except (OSError, ValueError, TypeError, KeyError,
            subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f'BINARY SAMPLE CHECK REJECTED: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
