"""Masked binary patterns, deterministic atom-accelerated reference verifier.

Do not use this as a replacement for the YARA-X production runtime. It verifies
our emitted subset without requiring network access or third-party packages.
"""
from __future__ import annotations
import re
from bisect import bisect_right
from dataclasses import dataclass
from functools import cached_property
from typing import Sequence

# One hex token per byte ("4F" or "??"), separated by whitespace.
HEX_PATTERN = re.compile(
    r"(?:[0-9A-Fa-f]{2}|\?\?)(?:\s+(?:[0-9A-Fa-f]{2}|\?\?))*\Z")
# A production mask must be long enough and mostly fixed to be specific.
MIN_PATTERN_BYTES = 28
MIN_FIXED_BYTES = 24


class Haystack:
    """Executable regions joined once, for many searches over the same set.

    A search costs one scan of the joined buffer instead of one call per region,
    which dominates when there are thousands of small archive members. A match
    must still lie inside one region: bytes of neighbouring ranges or files are
    never combined.
    """

    def __init__(self, regions: Sequence[tuple[int, bytes]]):
        self.data = b''.join(data for _, data in regions)
        self.bases = [base for base, _ in regions]
        self.starts, self.ends = [], []
        end = 0
        for _, data in regions:
            self.starts.append(end)
            end += len(data)
            self.ends.append(end)


@dataclass(frozen=True)
class Pattern:
    data: bytes
    mask: bytes  # 0xFF: fixed byte; 0x00: wildcard byte

    def __post_init__(self):
        if len(self.data) != len(self.mask) or not self.data:
            raise ValueError('invalid pattern lengths')
        if any(m not in (0, 255) for m in self.mask):
            raise ValueError('mask must contain 0x00 or 0xff')

    @classmethod
    def from_hex(cls, expr: str):
        chunks = expr.split()
        return cls(bytes(0 if ch == '??' else int(ch, 16) for ch in chunks),
                   bytes(0 if ch == '??' else 255 for ch in chunks))

    @cached_property
    def _hex(self) -> str:
        return ' '.join(
            f'{b:02X}' if m else '??' for b, m in zip(self.data, self.mask))

    def to_hex(self) -> str:
        return self._hex

    @cached_property
    def fixed(self) -> int:
        return self.mask.count(255)

    def atom(self):
        """Longest fixed run as (offset, bytes); computed once per pattern."""
        return self._atom

    @cached_property
    def _atom(self) -> tuple[int, bytes]:
        best = (0, b'')
        start = 0
        for i in range(len(self.mask) + 1):
            if i == len(self.mask) or self.mask[i] == 0:
                if i - start > len(best[1]):
                    best = start, self.data[start:i]
                start = i + 1
        return best

    @cached_property
    def _runs(self) -> tuple[tuple[int, bytes], ...]:
        """Every fixed run as (offset, bytes), longest first."""
        runs, start = [], 0
        for i in range(len(self.mask) + 1):
            if i == len(self.mask) or self.mask[i] == 0:
                if i > start:
                    runs.append((start, self.data[start:i]))
                start = i + 1
        return tuple(sorted(runs, key=lambda run: -len(run[1])))

    def matches_at(self, data: bytes, pos: int):
        if pos < 0 or pos + len(self.data) > len(data):
            return False
        for offset, run in self._runs:
            if not data.startswith(run, pos + offset):
                return False
        return True

    def search(self,
               regions: Sequence[tuple[int, bytes]] | Haystack,
               first_only=False):
        if isinstance(regions, Haystack):
            return self._search_joined(regions, first_only)
        results = []
        for base, data in regions:
            for loc in self._positions(data):
                results.append(base + loc)
                if first_only:
                    return results
        return results

    def _positions(self, data: bytes):
        """Ascending match positions in one buffer."""
        start, atom = self.atom()
        if len(atom) < 5:
            # A short fixed run is an optimization limit, not a non-match.
            # Scan every possible position rather than losing valid evidence.
            for loc in range(max(0, len(data) - len(self.data) + 1)):
                if self.matches_at(data, loc):
                    yield loc
            return
        at = data.find(atom)
        while at != -1:
            if self.matches_at(data, at - start):
                yield at - start
            at = data.find(atom, at + 1)

    def _search_joined(self, haystack: Haystack, first_only):
        results = []
        for loc in self._positions(haystack.data):
            index = bisect_right(haystack.starts, loc) - 1
            if loc + len(self.data) > haystack.ends[index]:
                continue  # straddles two regions: not a match
            results.append(haystack.bases[index] + loc - haystack.starts[index])
            if first_only:
                break
        return results
