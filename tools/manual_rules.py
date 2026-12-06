#!/usr/bin/env python3
"""Create CVE records from hex masks or miner reports; render and lint packs."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from factory.patterns import HEX_PATTERN, MIN_FIXED_BYTES, MIN_PATTERN_BYTES
from factory.signature_identity import CHANNELS, CVE_ID, PLATFORM, new_record_id
from factory.hashing import sha256_file
from tools.production_db import (ReleaseRejected, render_pack,
                                 validate_source_pack)


def normalized_hex(pattern: str) -> str:
    if not HEX_PATTERN.fullmatch(pattern.strip()):
        raise ReleaseRejected(
            'manual signatures require hexadecimal byte tokens or ?? wildcards')
    return ' '.join(pattern.upper().split())


def analyze_hex(pattern: str) -> tuple[int, int]:
    tokens = normalized_hex(pattern).split()
    return len(tokens), sum('?' not in token for token in tokens)


def initialize(cve: str,
               patterns: list[str],
               out: Path,
               *,
               record_key: str = 'default',
               channel: str = 'test',
               notes: str | None = None,
               fixed_patterns: list[str] | None = None,
               source_type: str = 'manual') -> dict:
    if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
        raise ReleaseRejected('invalid CVE identifier')
    if channel not in CHANNELS:
        raise ReleaseRejected('channel must be test or production')
    if channel == 'production' and fixed_patterns:
        raise ReleaseRejected('range-wide fixed veto is unsafe in production')
    if out.exists() and any(out.iterdir()):
        raise ReleaseRejected('manual submission directory must be empty')
    if not patterns:
        raise ReleaseRejected('at least one hex pattern required')

    def entries_for(kind: str, texts: list[str]) -> list[dict]:
        entries = []
        for index, pattern in enumerate(texts):
            normalized = normalized_hex(pattern)
            length, fixed = analyze_hex(normalized)
            if length < MIN_PATTERN_BYTES or fixed < MIN_FIXED_BYTES:
                raise ReleaseRejected(
                    f'too-short manual rule; minimum {MIN_PATTERN_BYTES} bytes / '
                    f'{MIN_FIXED_BYTES} completely fixed bytes')
            entries.append({
                'id': f'{cve}-{kind}-{index:02d}',
                'hex': normalized,
                'length': length,
                'fixed_bytes': fixed,
            })
        return entries

    normalized = [
        normalized_hex(p) for p in [*patterns, *(fixed_patterns or [])]
    ]
    if len(set(normalized)) != len(normalized):
        raise ReleaseRejected('duplicate byte pattern')
    entries = entries_for(source_type, patterns)
    pack = {
        'schema_version':
            3,
        'cve':
            cve,
        'records': [{
            'record_id':
                new_record_id(cve, record_key),
            'channel':
                channel,
            'source_type':
                source_type,
            'platform':
                dict(PLATFORM),
            'rules':
                entries,
            **({
                'fixed_rules': entries_for('fixed', fixed_patterns)
            } if fixed_patterns else {}),
            **({
                'notes': notes
            } if notes else {}),
        }],
    }
    source = render_pack(pack)
    metadata = json.dumps(pack, indent=2, sort_keys=True) + '\n'
    if max(len(source.encode('utf-8')),
           len(metadata.encode('utf-8'))) > 1 << 20:
        raise ReleaseRejected('oversized metadata/rules')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'pack.json').write_text(metadata, encoding='utf-8')
    (out / 'rules-exec.yar').write_text(source, encoding='utf-8')
    return pack


def selected_masks(report: dict, cve: str) -> list[str]:
    """Extract the greedy cover, never the fixed-code diagnostic patterns."""
    if (not isinstance(report, dict) or report.get('cve') != cve or
            report.get('status') != 'CANDIDATES'):
        raise ReleaseRejected('miner report has no candidates for this CVE')
    coverage = report.get('coverage')
    if not isinstance(coverage, dict) or not coverage:
        raise ReleaseRejected(
            'miner report needs selected coverage; use --affected builds')
    patterns = list(
        dict.fromkeys(
            normalized_hex(item['hex'])
            for info in coverage.values()
            for item in info['selected']))
    if not patterns:
        raise ReleaseRejected('miner report contains no selected masks')
    return patterns


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)
    init = sub.add_parser('init')
    init.add_argument('--cve', required=True)
    inputs = init.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--hex',
                        action='append',
                        help='YARA hex byte tokens; repeat for alternatives')
    inputs.add_argument(
        '--from-report',
        type=Path,
        help='selected positive masks from a miner coverage report')
    init.add_argument('--record-key',
                      default='default',
                      help='stable key when a CVE owns multiple records')
    init.add_argument('--channel',
                      choices=('test', 'production'),
                      default='test')
    init.add_argument(
        '--fixed-hex',
        action='append',
        help='test-channel fixed-code diagnostic (repeat for alternatives)')
    init.add_argument('--notes',
                      help='fix reference, sample digests, limitations')
    init.add_argument('--output', type=Path, required=True)
    lint = sub.add_parser('lint')
    lint.add_argument('--directory', type=Path, required=True)
    render = sub.add_parser('render')
    render.add_argument('--directory', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.cmd == 'init':
            patterns = args.hex
            source_type = 'manual'
            notes = args.notes
            if args.from_report:
                if args.channel != 'test' or args.fixed_hex:
                    raise ReleaseRejected(
                        'miner reports create test records only')
                report = json.loads(args.from_report.read_text())
                patterns = selected_masks(report, args.cve)
                source_type = 'factory'
                provenance = ('Miner report SHA-256: ' +
                              sha256_file(args.from_report) + '.')
                notes = f'{notes} {provenance}' if notes else provenance
            pack = initialize(args.cve,
                              patterns,
                              args.output,
                              record_key=args.record_key,
                              channel=args.channel,
                              notes=notes,
                              fixed_patterns=args.fixed_hex,
                              source_type=source_type)
        else:
            pack_path = args.directory / 'pack.json'
            rule_path = args.directory / 'rules-exec.yar'
            pack = json.loads(pack_path.read_text())
            if args.cmd == 'render':
                if pack_path.is_symlink() or rule_path.is_symlink():
                    raise ReleaseRejected(
                        'symlinked source files are not permitted')
                source = render_pack(pack)
                if len(source.encode('utf-8')) > 1 << 20 or pack_path.stat(
                ).st_size > 1 << 20:
                    raise ReleaseRejected('oversized metadata/rules')
                rule_path.write_text(source, encoding='utf-8')
            validate_source_pack(pack, rule_path, packfile=pack_path)
        print(
            json.dumps(
                {
                    'status': 'PASS',
                    'cve': pack['cve'],
                    'record_count': len(pack['records']),
                    'channel': pack['records'][0]['channel'],
                },
                sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'MANUAL RULE REJECTED: {exc}')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
