"""Map an upstream source patch onto the machine code of a built binary.

The patch's *pre-image* line ranges are translated through the DWARF line
table of a matching debug-symbol file into virtual addresses, and
those addresses are grouped by the ELF function symbol that contains them.
The result is evidence of *where the vulnerable source lines were compiled*;
it is a localisation aid, not proof that a derived mask is semantically right.

Line numbers drift between a distribution's source and the upstream parent
commit, so matching is by source *basename* and the function set (not the exact
line) is what downstream mining relies on.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

_FILE = re.compile(r'^--- (?:a/)?(\S+)')
_HUNK = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@')
SOURCE_SUFFIXES = ('.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.inc')


@dataclass(frozen=True)
class FunctionRange:
    name: str
    start: int
    end: int


@dataclass
class PatchMapping:
    functions: list[FunctionRange] = field(default_factory=list)
    line_addresses: set[int] = field(default_factory=set)
    unmatched_files: list[str] = field(default_factory=list)


def _is_code_path(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return (path.endswith(SOURCE_SUFFIXES) and
            not any(p in ('test', 'tests', 'testing', 'fuzz', 'fuzzing', 'doc',
                          'docs', 'examples', 'example', 'contrib')
                    for p in parts[:-1]) and
            not PurePosixPath(path).name.startswith('test'))


_CONTEXT_NAME = re.compile(r'([A-Za-z_]\w*)\s*\(')
_KEYWORDS = frozenset({'if', 'for', 'while', 'switch', 'sizeof', 'return'})
_HUNK_CONTEXT = re.compile(r'^@@ [^@]+ @@\s*(.*)$')


def patched_function_names(text: str) -> set[str]:
    """Function names from hunk headers of C/C++ files in a unified diff.

    Git's default C heuristic reports the nearest preceding line that starts in
    column 0 - for GNU/Linux/BSD style code this is the function signature.
    Names are the only link between a distribution build and the upstream
    patch that survives line-number drift, so no line numbers are used here.
    """
    names, current = set(), None
    for line in text.splitlines():
        match = _FILE.match(line)
        if match:
            current = match.group(1) if _is_code_path(match.group(1)) else None
            continue
        if current and line.startswith('@@'):
            context = _HUNK_CONTEXT.match(line)
            for found in (_CONTEXT_NAME.finditer(context.group(1))
                          if context else ()):
                if found.group(1) not in _KEYWORDS:
                    names.add(found.group(1))
                    break
    return names


def parse_patch(text: str) -> dict[str, list[tuple[int, int]]]:
    """Return source path -> pre-image ``(first_line, last_line)`` ranges.

    Only C/C++ sources and headers are considered; tests, docs and build files
    cannot contain the vulnerable machine code. Pure additions (zero removed
    lines) are anchored on the line the new code was inserted after, because a
    missing guard is attributable to the code that lacked it.
    """
    result: dict[str, list[tuple[int, int]]] = {}
    current = None
    for line in text.splitlines():
        match = _FILE.match(line)
        if match:
            path = match.group(1)
            keep = _is_code_path(path)
            current = path if keep else None
            continue
        hunk = _HUNK.match(line)
        if hunk and current:
            first = int(hunk.group(1))
            count = int(hunk.group(2)) if hunk.group(2) is not None else 1
            if count == 0:
                first, count = max(first, 1), 1
            result.setdefault(current, []).append((first, first + count - 1))
    return result


def _function_symbols(elf: ELFFile) -> list[FunctionRange]:
    found = {}
    for section in elf.iter_sections():
        if not isinstance(section, SymbolTableSection):
            continue
        for symbol in section.iter_symbols():
            if (symbol['st_info']['type'] == 'STT_FUNC' and
                    symbol['st_size'] > 0 and
                    isinstance(symbol['st_shndx'], int) and symbol.name):
                if not 0 <= symbol['st_shndx'] < elf.num_sections():
                    continue
                code = elf.get_section(symbol['st_shndx'])
                # Separate debug files (-dbgsym, debuginfod) keep the symbols
                # of code sections whose bytes are stripped (SHT_NOBITS), so
                # only a relocatable object needs the bytes to be present.
                if not code['sh_flags'] & 0x4 or (code['sh_type']
                                                  == 'SHT_NOBITS' and
                                                  elf['e_type'] == 'ET_REL'):
                    continue
                start = int(symbol['st_value'])
                size = int(symbol['st_size'])
                base = 0 if elf['e_type'] == 'ET_REL' else int(code['sh_addr'])
                relative = start - base
                if relative < 0 or size > int(code['sh_size']) - relative:
                    continue
                if elf['e_type'] == 'ET_REL':
                    start += int(code['sh_offset'])
                found[(start, start + size, symbol.name)] = symbol.name
    return sorted((FunctionRange(n, s, e) for (s, e, _), n in found.items()),
                  key=lambda f: f.start)


def function_ranges(debug_file: Path) -> list[FunctionRange]:
    with Path(debug_file).open('rb') as stream:
        return _function_symbols(ELFFile(stream))


def _line_rows(elf: ELFFile):
    """Yield ``(address, basename, line)`` for every DWARF line row."""
    dwarf = elf.get_dwarf_info()
    for unit in dwarf.iter_CUs():
        program = dwarf.line_program_for_CU(unit)
        if program is None:
            continue
        files = program['file_entry']
        version = program.header['version']
        for entry in program.get_entries():
            state = entry.state
            if state is None or state.end_sequence or state.line is None:
                continue
            index = state.file if version >= 5 else state.file - 1
            if not 0 <= index < len(files):
                continue
            raw = files[index].name
            name = raw.decode('utf-8', 'replace') if isinstance(
                raw, bytes) else str(raw)
            yield state.address, PurePosixPath(name).name, state.line


def map_patch(
    debug_file: Path,
    patch_text: str,
    extra_names: frozenset[str] = frozenset()) -> PatchMapping:
    """Translate a patch's removed/anchored lines into functions and VAs.

    ``extra_names`` adds functions the patch does not name but that contain
    the patched code, such as the callers a static function was inlined into.
    """
    wanted: dict[str, list[tuple[int, int]]] = {}
    for path, ranges in parse_patch(patch_text).items():
        wanted.setdefault(PurePosixPath(path).name, []).extend(ranges)
    mapping = PatchMapping()
    with Path(debug_file).open('rb') as stream:
        elf = ELFFile(stream)
        functions = _function_symbols(elf)
        starts = [f.start for f in functions]
        seen_files = set()
        # ET_REL DWARF line addresses may be section-relative. Without
        # section identity, multiple executable sections are ambiguous.
        # Use named symbols only in that case, never assign a line to the
        # wrong function. With a single section translate to file offsets.
        base = 0
        use_lines = elf.has_dwarf_info()
        if elf['e_type'] == 'ET_REL':
            code = [
                s for s in elf.iter_sections() if s['sh_flags'] &
                0x4 and s['sh_size'] and s['sh_type'] != 'SHT_NOBITS'
            ]
            use_lines = use_lines and len(code) == 1
            if use_lines:
                base = int(code[0]['sh_offset'])
        for address, name, line in (_line_rows(elf) if use_lines else ()):
            address += base
            ranges = wanted.get(name)
            if not ranges:
                continue
            seen_files.add(name)
            if any(lo <= line <= hi for lo, hi in ranges):
                mapping.line_addresses.add(address)
        mapping.unmatched_files = sorted(set(wanted) - seen_files)
    chosen = {}
    for address in mapping.line_addresses:
        index = bisect_right(starts, address) - 1
        if index >= 0 and functions[index].start <= address < functions[
                index].end:
            chosen[functions[index].start] = functions[index]
    # Primary selector: symbols named by the patch (compiler clones such as
    # name.isra.0/name.cold are the same source function).
    names = patched_function_names(patch_text) | set(extra_names)
    for function in functions:
        if function.name.split('.')[0] in names:
            chosen[function.start] = function
    mapping.functions = sorted(chosen.values(), key=lambda f: f.start)
    return mapping
