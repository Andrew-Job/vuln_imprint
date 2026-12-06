"""Instruction-aligned x86-64 mining with Capstone decoder detail.

Never derive displacement or immediate byte positions from printed assembly.
Unknown relocations and invalid instruction encodings are excluded from masks.
"""
from __future__ import annotations

from dataclasses import dataclass
from bisect import bisect_left
from pathlib import Path

from capstone import (CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_64, Cs,
                      CsError)
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from .elf import ELF, UnsupportedBinary
from .patterns import MIN_FIXED_BYTES, MIN_PATTERN_BYTES, Pattern


@dataclass(frozen=True)
class Instruction:
    section: str
    va: int
    file_offset: int
    raw: bytes
    normalized: Pattern


def _clear_field(mask: bytearray, offset: int, size: int) -> bool:
    if not isinstance(offset, int) or not isinstance(size, int):
        return False
    if offset < 0 or size <= 0 or offset + size > len(mask):
        return False
    mask[offset:offset + size] = b'\x00' * size
    return True


def mask_instruction(
        insn, relocations: list[tuple[int, int | None]]) -> Pattern | None:
    """Mask precisely encoded relocations and address-dependent operands."""
    raw = bytes(insn.bytes)
    if not raw or len(raw) > 15:
        return None
    mask = bytearray(b'\xff' * len(raw))
    start, end = int(insn.address), int(insn.address) + len(raw)
    for at, size in relocations:
        if start <= at < end:
            if size is None or at + size > end:
                return None
            if not _clear_field(mask, at - start, size):
                return None
        elif at < start and size is not None and at + size > start:
            return None
        elif at < start and size is None and start - at <= 15:
            # Unknown relocation width: conservatively exclude nearby code.
            return None
    if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
           for op in insn.operands):
        if not _clear_field(mask, insn.disp_offset, insn.disp_size):
            return None
    if (insn.group(CS_GRP_CALL) or insn.group(CS_GRP_JUMP)) and any(
            op.type == X86_OP_IMM for op in insn.operands):
        if not _clear_field(mask, insn.imm_offset, insn.imm_size):
            return None
    return Pattern(raw, bytes(mask))


def disassemble(
        path: Path,
        symbols: list[str] | None = None,
        max_instructions: int = 150000,
        address_ranges: list[tuple[int, int]] | None = None
) -> list[Instruction]:
    """Decode executable code into relocation-aware instructions.

    symbols scopes decoding to named functions of an unstripped ELF;
    address_ranges scopes it to [start, end) pairs in decoding coordinates:
    virtual addresses for linked ELF and file offsets for ET_REL.
    Starting a range at a function's first byte keeps decoding aligned.
    """
    if max_instructions < 1:
        raise ValueError('max_instructions must be positive')
    elf = ELF(path)
    if elf.kind != 1 and not elf.sections:
        # Native Scanner may safely scan a stripped, sectionless ET_EXEC/DYN,
        # but Factory cannot safely mine relocation-aware masks from one.
        raise UnsupportedBinary(
            'sectionless linked ELF is not a safe mining input')
    relocs = elf.relocations()
    if symbols and address_ranges:
        raise ValueError('use either symbols or address_ranges')
    scopes = elf.symbol_ranges(symbols) if symbols else None
    if address_ranges:
        scopes = _address_scopes(elf, address_ranges)
    if scopes is not None and not scopes:
        return []  # never silently fall back to unscoped mining
    try:
        return _decode(elf, relocs, scopes, max_instructions)
    except CsError as exc:
        # Surface decoder failures as a normal, catchable input error.
        raise UnsupportedBinary(f'disassembly failed: {path}: {exc}') from exc


def _address_scopes(elf: ELF, ranges) -> list[tuple[str, int, int]]:
    """Intersect virtual ranges with code regions as (section, start, size)."""
    scopes = []
    for name, va, _offset, data in elf.code_regions():
        for start, end in ranges:
            lo, hi = max(start, va), min(end, va + len(data))
            if lo < hi:
                scopes.append((name, lo, hi - lo))
    return sorted(scopes)


def _decode(elf: ELF, relocs, scopes, max_instructions: int):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    decoder.skipdata = False
    output = []
    seen = set()
    for name, va, offset, data in elf.code_regions():
        # Index relocation offsets once; passing the entire section's relocation
        # table to every instruction has quadratic cost on large object files.
        entries = sorted(relocs.get(name, []), key=lambda item: item[0])
        positions = [item[0] for item in entries]
        ranges = [(va, len(data))] if scopes is None else [
            (start, size) for sec, start, size in scopes if sec == name
        ]
        for start, size in ranges:
            relative = start - va
            if relative < 0 or size < 1 or relative + size > len(data):
                continue
            block = data[relative:relative + size]
            cursor = 0
            while cursor < len(block):
                # Decode contiguous instructions in one Capstone call instead of
                # repeatedly copying the remaining suffix (quadratic overhead).
                before = cursor
                for decoded in decoder.disasm(block[cursor:], start + cursor):
                    insn_offset = offset + relative + decoded.address - start
                    key = (name, decoded.address)
                    lo = bisect_left(positions, int(decoded.address) - 15)
                    hi = bisect_left(positions,
                                     int(decoded.address) + decoded.size)
                    normalized = mask_instruction(decoded, entries[lo:hi])
                    if normalized is not None and key not in seen:
                        output.append(
                            Instruction(name, decoded.address, insn_offset,
                                        bytes(decoded.bytes), normalized))
                        seen.add(key)
                        if len(output) >= max_instructions:
                            return sorted(output,
                                          key=lambda ins: ins.file_offset)
                    cursor = int(decoded.address) + decoded.size - start
                # Capstone stops on invalid data; resume *after* the invalid
                # byte. A gap breaks instruction-aligned pattern windows.
                if cursor == before or cursor < len(block):
                    cursor += 1
    return sorted(output, key=lambda ins: ins.file_offset)


def normalized_windows(instructions,
                       min_instructions=6,
                       max_instructions=15,
                       min_bytes=MIN_PATTERN_BYTES,
                       max_bytes=96,
                       min_fixed=MIN_FIXED_BYTES,
                       *,
                       deduplicate=True):
    """Extract contiguous instruction-aligned masked windows.

    No candidate is fabricated by replacing unknown instruction bytes with
    wildcards. Only decoded relative fields and supported relocations vary.
    """
    seen = set()
    for start, first in enumerate(instructions):
        buf, mask = bytearray(), bytearray()
        last_end = first.file_offset
        for j in range(start, min(len(instructions), start + max_instructions)):
            ins = instructions[j]
            if ins.section != first.section or ins.file_offset != last_end:
                break
            if len(buf) + len(ins.raw) > max_bytes:
                break
            buf.extend(ins.raw)
            mask.extend(ins.normalized.mask)
            last_end += len(ins.raw)
            n = j - start + 1
            if n < min_instructions or len(buf) < min_bytes:
                continue
            if mask.count(255) < min_fixed or mask.count(255) < .70 * len(mask):
                continue
            pat = Pattern(bytes(buf), bytes(mask))
            atom = pat.atom()[1]
            if len(atom) < 6:
                continue
            if deduplicate:
                if pat.to_hex() in seen:
                    continue
                seen.add(pat.to_hex())
            yield pat, first.file_offset, n
