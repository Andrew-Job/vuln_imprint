"""Validated ELF64/x86-64 adapter backed by pyelftools.

All offsets are checked against original file bytes before extraction.  The
Factory intentionally supports only ELF ET_REL/ET_EXEC/ET_DYN on x86-64.
This module does not implement an independent ELF parser.
"""
from __future__ import annotations

from bisect import bisect_right
from io import BytesIO
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from elftools.elf.relocation import RelocationSection

_PAGE = 4096


class UnsupportedBinary(ValueError):
    """Input is not a supported ELF image or contains unsafe ranges."""


class NoExecutableCode(UnsupportedBinary):
    """Valid ELF has no file-backed executable ranges."""


# Supported x86-64 relocation widths (System V AMD64 ABI, relocation types).
# Unknown relocations are represented with width None and reject matching code.
_RELOC_WIDTH = {
    1: 8,
    2: 4,
    4: 4,
    9: 4,
    10: 4,
    11: 4,
    24: 8,
    41: 4,
    42: 4,
}


class ELF:

    def __init__(self, path: Path):
        self.path = Path(path)
        self._spans: list[tuple[int, int, str]] | None = None
        self._span_starts: list[int] = []
        if self.path.stat().st_size > (1 << 30):
            raise UnsupportedBinary('ELF input exceeds 1 GiB limit')
        self.raw = self.path.read_bytes()
        if len(self.raw) > (1 << 30):
            raise UnsupportedBinary('ELF input exceeds 1 GiB limit')
        try:
            self._file = ELFFile(BytesIO(self.raw))
            if (self._file.elfclass != 64 or not self._file.little_endian or
                    self._file['e_machine'] != 'EM_X86_64' or
                    self._file['e_type']
                    not in ('ET_REL', 'ET_EXEC', 'ET_DYN')):
                raise UnsupportedBinary(
                    f'expected x86-64 little-endian ELF64: {path}')
            self.kind = {
                'ET_REL': 1,
                'ET_EXEC': 2,
                'ET_DYN': 3
            }[self._file['e_type']]
            if self._file.num_sections() > 100000 or self._file.num_segments(
            ) > 10000:
                raise UnsupportedBinary(
                    'ELF header table count exceeds safety limit')
            self.machine = 62
            self.sections = {}
            self.segments = []
            self._section_indexes = {}
            for index, section in enumerate(self._file.iter_sections()):
                if section['sh_type'] not in ('SHT_NULL', 'SHT_NOBITS'):
                    self._check_range(int(section['sh_offset']),
                                      int(section['sh_size']))
                if (section['sh_type'] in ('SHT_NULL', 'SHT_NOBITS') or
                        not section['sh_flags'] & 0x4):
                    continue
                address = int(section['sh_addr'])
                offset = int(section['sh_offset'])
                size = int(section['sh_size'])
                self._check_range(offset, size)
                # Section names are not unique in valid ELF files (for example
                # repeated .text in relocatable objects); the native scanner
                # accepts them, so disambiguate by section index here.
                key = section.name
                if key in self.sections:
                    key = f'{section.name}#{index}'
                # Relocatable sections commonly all start at VA zero. Use
                # original file offsets as internal decoding coordinates,
                # never as linked virtual addresses.
                self.sections[key] = (offset if self.kind == 1 else address,
                                      offset, size)
                self._section_indexes[index] = key
            for segment in self._file.iter_segments():
                if segment['p_type'] != 'PT_LOAD':
                    continue
                offset = int(segment['p_offset'])
                size = int(segment['p_filesz'])
                self._check_range(offset, size)
                if size > int(segment['p_memsz']):
                    raise UnsupportedBinary('ELF PT_LOAD filesz exceeds memsz')
                if size and int(segment['p_flags']) & 1:
                    self.segments.append(
                        (int(segment['p_vaddr']), offset, size))
            if (self.kind == 1 and
                    not any(size for _, _, size in self.sections.values())) or (
                        self.kind != 1 and not self.segments):
                raise NoExecutableCode('no executable ELF code ranges')
            self._mapped_sections = {}
            if self.kind != 1:
                for name, (address, offset, size) in self.sections.items():
                    if not size:
                        continue
                    pieces = []
                    for segment in self.segments:
                        segment_va, segment_offset, segment_size = segment
                        start = max(offset, segment_offset)
                        end = min(offset + size, segment_offset + segment_size)
                        if start >= end:
                            continue
                        section_va = address + start - offset
                        mapped_va = segment_va + start - segment_offset
                        if section_va != mapped_va:
                            raise UnsupportedBinary(
                                f'executable section {name} '
                                'does not map to PT_LOAD bytes')
                        if mapped_va + end - start - 1 > 0xffffffffffffffff:
                            raise UnsupportedBinary(
                                'ELF virtual address overflow')
                        pieces.append((mapped_va, start, end - start))
                    if pieces:
                        self._mapped_sections[name] = pieces
        except (ELFError, EOFError, IndexError, OverflowError,
                ValueError) as exc:
            if isinstance(exc, UnsupportedBinary):
                raise
            raise UnsupportedBinary(
                f'invalid ELF layout: {self.path}: {exc}') from exc

    def _check_range(self, offset: int, length: int) -> None:
        if offset < 0 or length < 0 or offset > len(
                self.raw) or length > len(self.raw) - offset:
            raise UnsupportedBinary(f'ELF range outside file: {self.path}')

    def executable_ranges(self) -> list[tuple[int, bytes]]:
        """The bytes the native Scanner scans, as (file offset, data).

        Objects: executable sections. Linked images: PF_X PT_LOAD segments in
        whole pages. Overlapping ranges are joined, as in scanner/src/elf.cc.
        """
        if self.kind == 1:
            spans = [(offset, offset + size)
                     for _, offset, size in self.sections.values()
                     if size]
        else:
            spans = [(offset - offset % _PAGE,
                      min(len(self.raw),
                          (offset + size + _PAGE - 1) // _PAGE * _PAGE))
                     for _, offset, size in self.segments]
        merged: list[list[int]] = []
        for begin, end in sorted(spans):
            if merged and begin < merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([begin, end])
        return [(begin, self.raw[begin:end]) for begin, end in merged]

    def code_regions(self) -> list[tuple[str, int, int, bytes]]:
        """(section, VA, file offset, code), suitable for machine-code decoding."""
        if self.kind == 1:
            return [(name, address, offset, self.raw[offset:offset + size])
                    for name, (address, offset, size) in self.sections.items()
                    if size]
        if self._file.num_sections():
            return [(name, address, offset, self.raw[offset:offset + size])
                    for name, pieces in self._mapped_sections.items()
                    for address, offset, size in pieces]
        return [(f'PT_LOAD_{i}', address, offset,
                 self.raw[offset:offset + size])
                for i, (address, offset, size) in enumerate(self.segments)]

    def symbol_ranges(self, names: list[str]) -> list[tuple[str, int, int]]:
        """Return bounded executable symbol ranges, never guesses from objdump text."""
        wanted = set(names)
        found = set()
        ranges = []
        for section in self._file.iter_sections():
            if not isinstance(section, SymbolTableSection):
                continue
            for symbol in section.iter_symbols():
                if symbol.name not in wanted or symbol['st_info'][
                        'type'] != 'STT_FUNC':
                    continue
                section_index = symbol['st_shndx']
                if not isinstance(section_index, int):
                    continue
                code_name = self._section_indexes.get(section_index)
                if code_name is None:
                    continue
                base, _, size = self.sections[code_name]
                address = int(symbol['st_value'])
                if self.kind == 1:
                    address += base
                length = int(symbol['st_size'])
                if length <= 0 or address < base or length > size - (address -
                                                                     base):
                    continue
                signature = (code_name, address, length)
                if signature not in found:
                    ranges.append(signature)
                    found.add(signature)
        return sorted(ranges)

    def _section_at(self, address: int) -> str | None:
        """Executable section containing a virtual address (O(log n))."""
        if self._spans is None:
            self._spans = sorted(
                (base, base + size, name)
                for name, (base, _, size) in self.sections.items()
                if size)
            self._span_starts = [span[0] for span in self._spans]
        index = bisect_right(self._span_starts, address) - 1
        if index < 0:
            return None
        start, end, name = self._spans[index]
        return name if start <= address < end else None

    def relocations(self) -> dict[str, list[tuple[int, int | None]]]:
        """Relocation coordinates are target-section-relative for ET_REL."""
        result = {}
        for section in self._file.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            target = self._section_indexes.get(int(section['sh_info']))
            if self.kind == 1 and target is None:
                continue
            for relocation in section.iter_relocations():
                address = int(relocation['r_offset'])
                width = _RELOC_WIDTH.get(int(relocation['r_info_type']))
                if self.kind == 1:
                    base = self.sections[target][0]
                    result.setdefault(target, []).append(
                        (base + address, width))
                else:
                    # Dynamic relocation offsets are virtual addresses.
                    name = self._section_at(address)
                    if name is not None:
                        result.setdefault(name, []).append((address, width))
        return result
