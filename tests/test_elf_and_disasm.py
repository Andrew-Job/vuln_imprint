"""ELF adapter, decoding scope and window extraction on real compiler output."""
from __future__ import annotations

import subprocess

import pytest

from factory.disasm import disassemble, normalized_windows
from factory.elf import ELF
from tests.support import AFFECTED_C, compile_object
from tools.patch_map import function_ranges

DUPLICATE_TEXT_ASM = """
.section .text.dup,"axG",@progbits,g1,comdat
.globl f1
.type f1,@function
f1:
    pushq %rbp
    movq %rsp, %rbp
    movl $0x11223344, %eax
    popq %rbp
    ret
.size f1, .-f1
.section .text.dup,"axG",@progbits,g2,comdat
.globl f2
.type f2,@function
f2:
    pushq %rbp
    movq %rsp, %rbp
    movl $0x55667788, %eax
    popq %rbp
    ret
.size f2, .-f2
"""


def _assemble(tmp_path, source: str):
    src = tmp_path / 'dup.s'
    src.write_text(source)
    out = tmp_path / 'dup.o'
    for command in (['clang', '--target=x86_64-linux-gnu'], ['gcc']):
        proc = subprocess.run(
            [*command, '-c', '-x', 'assembler',
             str(src), '-o',
             str(out)],
            capture_output=True,
            text=True,
            check=False)
        if proc.returncode == 0 and out.read_bytes()[18:20] == b'\x3e\x00':
            return out
    raise AssertionError('no x86-64 ELF assembler available')


def test_duplicate_executable_section_names_stay_addressable(tmp_path):
    obj = _assemble(tmp_path, DUPLICATE_TEXT_ASM)
    elf = ELF(obj)
    names = sorted(n for n in elf.sections if n.startswith('.text.dup'))
    assert len(names) == 2 and names[0] == '.text.dup'
    assert names[1].startswith('.text.dup#')
    decoded = {bytes(i.raw) for i in disassemble(obj)}
    assert bytes.fromhex('b844332211') in decoded
    assert bytes.fromhex('b888776655') in decoded


def test_address_ranges_scope_decoding_to_one_function(tmp_path):
    obj = compile_object(tmp_path, 'process.c', AFFECTED_C)
    functions = {f.name: f for f in function_ranges(obj)}
    process = functions['process']
    scoped = disassemble(obj, address_ranges=[(process.start, process.end)])
    assert scoped
    assert all(process.start <= i.va < process.end for i in scoped)
    everything = disassemble(obj)
    assert any(i.va >= functions['helper'].start for i in everything)
    assert len(scoped) < len(everything)


def test_symbols_and_address_ranges_cannot_be_combined(tmp_path):
    obj = compile_object(tmp_path, 'process.c', AFFECTED_C)
    with pytest.raises(ValueError, match='either symbols or address_ranges'):
        disassemble(obj, ['process'], address_ranges=[(0, 16)])


def test_windows_are_instruction_aligned_and_meet_the_mask_limits(tmp_path):
    obj = compile_object(tmp_path, 'process.c', AFFECTED_C)
    decoded = disassemble(obj)
    starts = {i.file_offset for i in decoded}
    windows = list(normalized_windows(decoded))
    assert windows
    assert len({p.to_hex() for p, _, _ in windows}) == len(windows)
    for pattern, offset, count in windows:
        assert offset in starts and count >= 6
        assert 28 <= len(pattern.data) <= 96
        assert pattern.fixed >= 24 and pattern.fixed >= 0.7 * len(pattern.data)
        assert len(pattern.atom()[1]) >= 6
