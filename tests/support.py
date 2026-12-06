"""Shared fixtures for tests that need real ELF objects or Debian packages.

A missing compiler is a failure, not a skip: the project forbids skipped tests.
"""
from __future__ import annotations

import io
import subprocess
import tarfile
from pathlib import Path

AFFECTED_C = """int process(const int *p, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += p[i] * 3 + (p[i] ^ 0x5a5a) - i;
    for (int i = 0; i < n; i++) s ^= (p[i] << 3) + 17 * i;
    return s + n * 1234567;
}
int helper(int x) { return x * 977 + (x >> 3) + 0x1357; }
"""
FIXED_C = AFFECTED_C.replace(
    "    int s = 0;\n",
    "    int s = 0;\n    if (n < 0 || n > 4096) return -1;\n", 1)
UNRELATED_C = """int other(const char *q, int m) {
    int h = 5381;
    for (int i = 0; i < m; i++) h = h * 33 + q[i] + (h >> 7) * 31 + 0x9e37;
    return h ^ (m * 40503) ^ (h << 11);
}
"""
GUARD_PATCH = """diff --git a/lib/process.c b/lib/process.c
--- a/lib/process.c
+++ b/lib/process.c
@@ -1,3 +1,4 @@ process(const int *p, int n) {
     int s = 0;
+    if (n < 0 || n > 4096) return -1;
     for (int i = 0; i < n; i++) s += p[i] * 3 + (p[i] ^ 0x5a5a) - i;
"""


def compile_object(directory: Path,
                   filename: str,
                   source: str,
                   debug: bool = True,
                   optimize: str = '-O2') -> Path:
    """Compile *source* to an x86-64 ELF object (with DWARF by default)."""
    directory.mkdir(parents=True, exist_ok=True)
    src = directory / filename
    src.write_text(source)
    out = directory / (src.stem + '.o')
    errors = []
    for command in (['clang', '--target=x86_64-linux-gnu'], ['gcc']):
        proc = subprocess.run([
            *command, '-g' if debug else '-g0', optimize,
            '-fno-asynchronous-unwind-tables', '-c',
            str(src), '-o',
            str(out)
        ],
                              capture_output=True,
                              text=True,
                              check=False)
        if proc.returncode == 0 and out.read_bytes()[18:20] == b'\x3e\x00':
            return out
        errors.append(proc.stderr[:200])
    raise AssertionError(f'no x86-64 ELF compiler available: {errors}')


def make_deb(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:xz') as tar:
        for name, payload in entries:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    members = [('debian-binary', b'2.0\n'), ('data.tar.xz', buffer.getvalue())]
    out = b'!<arch>\n'
    for name, payload in members:
        out += (f'{name}/'.ljust(16) + '0'.ljust(12) + '0'.ljust(6) +
                '0'.ljust(6) + '100644'.ljust(8) +
                str(len(payload)).ljust(10)).encode() + b'`\n' + payload
        out += b'\n' if len(payload) % 2 else b''
    return out


def make_static_library(members: list[tuple[str, bytes]]) -> bytes:
    """A GNU ``ar`` static library: symbol table, long-name table, members."""

    def entry(name: str, body: bytes) -> bytes:
        header = (name.ljust(16) + '0'.ljust(12) + '0'.ljust(6) + '0'.ljust(6) +
                  '100644'.ljust(8) + str(len(body)).ljust(10)).encode()
        return header + b'`\n' + body + (b'\n' if len(body) % 2 else b'')

    long_names, refs = b'', []
    for name, _ in members:
        if len(name) > 15:
            refs.append(f'/{len(long_names)}')
            long_names += name.encode() + b'/\n'
        else:
            refs.append(name + '/')
    out = b'!<arch>\n' + entry('/', b'\0\0\0\0')
    if long_names:
        out += entry('//', long_names)
    for ref, (_, body) in zip(refs, members):
        out += entry(ref, body)
    return out
