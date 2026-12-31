"""Which bytes the native Scanner scans, and that the Factory agrees.

No mocked headers, vendor source copies, or silently skipped dependencies.
The pinned Git submodule must have been recursively initialized by CI.
"""

from pathlib import Path
import shutil
import struct
import subprocess

import pytest

from factory.elf import ELF

ROOT = Path(__file__).resolve().parents[1]

# Prints "skipped", "unparsed" or one "offset length vaddr" line per region.
HARNESS = r'''
#include "vulnimprint/elf.h"
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <vector>

int main(int argc, char** argv) {
  if (argc != 2) return 10;
  std::ifstream stream(argv[1], std::ios::binary);
  std::vector<std::uint8_t> bytes{std::istreambuf_iterator<char>(stream),
                                   std::istreambuf_iterator<char>()};
  try {
    const auto image = vulnimprint::inspect_image(bytes);
    if (!image.skipped.empty()) std::cout << "skipped\n";
    if (!image.unparsed.empty()) std::cout << "unparsed\n";
    for (const auto& r : image.regions) {
      std::cout << r.offset << ' ' << r.length << ' '
                << (r.vaddr ? static_cast<long long>(*r.vaddr) : -1) << '\n';
    }
  } catch (const std::runtime_error&) {
    std::cout << "rejected\n";
  }
  return 0;
}
'''


@pytest.fixture(scope='module')
def built(tmp_path_factory):
    assert (ROOT / 'external/elfio/elfio/elfio.hpp'
           ).is_file(), 'Pinned ELFIO Git submodule is required for native CI'
    compiler = shutil.which('g++') or shutil.which('clang++')
    cc = shutil.which('cc')
    assert compiler and cc, 'Native C/C++ compilers are mandatory in CI'
    work = tmp_path_factory.mktemp('regions')
    source = work / 'sample.c'
    source.write_text(
        '__attribute__((used)) const char sentinel[] = "VI_INERT_BYTES";\n'
        'int main(void) { return 0; }\n')
    images = {}
    for name, flags in (('rel', ['-c']), ('exe',
                                          ['-no-pie', '-Wl,-z,separate-code']),
                        ('dso', ['-shared', '-fPIC', '-Wl,-z,separate-code'])):
        images[name] = work / name
        subprocess.run(
            [cc, *flags, str(source), '-o',
             str(images[name])],
            check=True,
            timeout=45)
    harness = work / 'harness.cc'
    harness.write_text(HARNESS)
    subprocess.run([
        compiler, '-std=c++20', '-Wall', '-Wextra', '-Wpedantic', '-Werror',
        '-I',
        str(ROOT / 'scanner/include'), '-isystem',
        str(ROOT / 'external/elfio'),
        str(ROOT / 'scanner/src/elf.cc'),
        str(harness), '-o',
        str(work / 'harness')
    ],
                   check=True,
                   timeout=120)

    def inspect(data: bytes):
        sample = work / 'sample.bin'
        sample.write_bytes(data)
        output = subprocess.run(
            [str(work / 'harness'), str(sample)],
            check=True,
            capture_output=True,
            text=True,
            timeout=30).stdout.split('\n')[:-1]
        if output and not output[0][0].isdigit():
            return output[0]
        return [tuple(map(int, line.split())) for line in output]

    return images, inspect


def _patched(data: bytes, offset: int, fmt: str, *values) -> bytes:
    changed = bytearray(data)
    struct.pack_into(fmt, changed, offset, *values)
    return bytes(changed)


def _headers(data: bytes, offset_at: int, count_at: int, size: int):
    table, = struct.unpack_from('<Q', data, offset_at)
    count, = struct.unpack_from('<H', data, count_at)
    return [table + size * index for index in range(count)]


def _sections(data):
    return _headers(data, 40, 60, 64)


def _code_segments(data):
    return [
        at for at in _headers(data, 32, 56, 56)
        if struct.unpack_from('<II', data, at) in ((1, 5), (1, 7))
    ]


def _spans(regions):
    return [(offset, length) for offset, length, _ in regions]


def test_scanner_and_factory_select_the_same_bytes(built):
    images, inspect = built
    for name, path in images.items():
        regions = inspect(path.read_bytes())
        assert isinstance(regions, list) and regions, (name, regions)
        assert _spans(regions) == [
            (offset, len(data))
            for offset, data in ELF(path).executable_ranges()
        ], name


def test_read_only_data_of_a_separate_segment_is_not_code(built):
    images, inspect = built
    for name in ('exe', 'dso'):
        data = images[name].read_bytes()
        at = data.index(b'VI_INERT_BYTES')
        assert not any(
            start <= at < start + length for start, length, _ in inspect(data))


def test_headers_of_a_program_cannot_hide_its_code(built):
    images, inspect = built
    for name in ('exe', 'dso'):
        data = images[name].read_bytes()
        expected = inspect(data)
        no_table = _patched(_patched(data, 40, '<Q', 0), 58, '<HHH', 0, 0, 0)
        broken_table = _patched(data, 40, '<Q', 1 << 60)
        shrunk = cleared = data
        for at in _sections(data):
            flags, = struct.unpack_from('<Q', data, at + 8)
            if flags & 4:
                shrunk = _patched(shrunk, at + 32, '<Q', 1)
                cleared = _patched(cleared, at + 8, '<Q', flags & ~4)
        for changed in (no_table, broken_table, shrunk, cleared):
            assert inspect(changed) == expected
        # The loader maps whole pages, whatever the segment size says.
        short = data
        for at in _code_segments(data):
            short = _patched(short, at + 32, '<Q', 1)
        assert _spans(inspect(short))[0][0] == _spans(expected)[0][0]
        assert inspect(short)[0][1] == 4096


def test_objects_select_code_by_section(built):
    images, inspect = built
    data = images['rel'].read_bytes()
    regions = inspect(data)
    assert all(offset and vaddr == -1 for offset, _, vaddr in regions)
    assert inspect(_patched(data, 40, '<Q', 1 << 60)) == 'unparsed'
    assert inspect(_patched(data, 58, '<H', 1)) == 'unparsed'
    assert inspect(_patched(data, 60, '<H', 0x7fff)) == 'unparsed'
    no_code = data
    for at in _sections(data):
        flags, = struct.unpack_from('<Q', data, at + 8)
        no_code = _patched(no_code, at + 8, '<Q', flags & ~4)
    assert inspect(no_code) == 'skipped'
    # SHT_NULL is never selected, whatever its flags and span claim.
    first = _sections(data)[0]
    null = _patched(data, first + 8, '<Q', 4)
    null = _patched(null, first + 24, '<QQ', len(data) + 4096, 16)
    assert inspect(null) == regions


def test_foreign_broken_and_unknown_input(built):
    images, inspect = built
    for name, path in images.items():
        data = path.read_bytes()
        assert inspect(_patched(data, 18, '<H', 3)) == 'skipped'  # EM_386
        # The loader ignores the class byte, so it must not hide a program.
        assert inspect(_patched(data, 4, '<B', 1)) == 'unparsed', name
        assert inspect(data[:40]) == 'unparsed'
    assert inspect(b'\x01\x02\x03\x04') == 'rejected'
    program = images['exe'].read_bytes()
    assert inspect(_patched(program, 32, '<Q', 1 << 60)) == 'unparsed'
    outside = program
    for at in _code_segments(program):
        outside = _patched(outside, at + 32, '<Q', len(program) + 1)
    assert inspect(outside) == 'unparsed'
