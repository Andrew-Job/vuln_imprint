"""Pattern parsing, cached properties and the reference matcher."""
from factory.patterns import Haystack, Pattern
from tools import mask_miner


def test_short_atom_does_not_silently_drop_match():
    pattern = Pattern.from_hex('90 ?? 91 ?? 92')
    assert pattern.matches_at(bytes.fromhex('90 FF 91 AA 92'), 0)
    assert pattern.search([(100, bytes.fromhex('00 90 FF 91 AA 92'))]) == [101]
    assert pattern.search([(100, bytes.fromhex('00 90 FF 91 AA 92'))],
                          first_only=True) == [101]


def test_all_wildcards_matches_every_valid_position():
    pattern = Pattern.from_hex('?? ??')
    assert pattern.search([(7, b'ABC')]) == [7, 8]


def test_pattern_derived_values_are_stable_and_cached():
    pattern = Pattern.from_hex('48 83 EC ?? 89 7C 24 0C')
    assert pattern.to_hex() == '48 83 EC ?? 89 7C 24 0C'
    assert pattern.fixed == 7
    assert pattern.atom() == (4, bytes.fromhex('897C240C'))
    assert pattern.atom() is pattern.atom()


def test_joined_regions_match_exactly_like_separate_ones():
    pattern = Pattern.from_hex('41 42 43 44 45 ?? 47')
    regions = [(1000, b'..ABCDEfG..ABCDE'), (5000, b'fG'), (9000, b''),
               (7000, b'ABCDEfG')]
    joined = Haystack(regions)
    # The second occurrence only exists across a region boundary.
    assert pattern.search(joined) == [1002, 7000] == pattern.search(regions)
    assert pattern.search(joined, first_only=True) == [1002]
    assert Pattern.from_hex('41 ?? 43').search(joined) == [1002, 1011, 7000]
    assert pattern.search(Haystack([])) == []


def test_screening_skips_supersets_and_keeps_ranking_order(monkeypatch):
    code = bytes(range(1, 65))

    def window(offset, length):
        data = code[offset:offset + length]
        return {
            'file_offset': offset,
            'length': length,
            '_pattern': Pattern(data, b'\xff' * length),
        }

    scanned = []
    search = Pattern.search

    def spy(self, regions, first_only=False):
        scanned.append(len(self.data))
        return search(self, regions, first_only)

    monkeypatch.setattr(Pattern, 'search', spy)
    ranked = [window(0, 40), window(2, 30), window(30, 32)]
    accepted, truncated = mask_miner._accept(ranked, 0, [], [[(0, b'x' * 99)]])
    assert [item['file_offset'] for item in accepted] == [0, 2, 30]
    assert not truncated
    assert sorted(scanned) == [30, 32]  # the 40-byte superset is not scanned

    ranked = [window(0, 40), window(2, 30), window(30, 32)]
    accepted, truncated = mask_miner._accept(ranked, 1, [], [[(0, b'x' * 99)]])
    assert [item['file_offset'] for item in accepted] == [0] and truncated


def test_screening_checks_containment_across_streams():
    # These windows come from independent binaries at overlapping file offsets.
    ranked = [
        {
            'file_offset': 0,
            'length': 4,
            '_pattern': Pattern.from_hex('AA BB CC DD')
        },
        {
            'file_offset': 1,
            'length': 2,
            '_pattern': Pattern.from_hex('11 22')
        },
    ]
    accepted, truncated = mask_miner._accept(
        ranked, 0, [], [[(0, bytes.fromhex('AA BB CC DD'))]])
    assert accepted == [ranked[1]]
    assert not truncated


def test_screening_does_not_imply_fixed_bytes_from_wildcards():
    ranked = [
        {
            'file_offset': 0,
            'length': 4,
            '_pattern': Pattern.from_hex('AA ?? CC DD')
        },
        {
            'file_offset': 1,
            'length': 2,
            '_pattern': Pattern.from_hex('11 CC')
        },
    ]
    accepted, truncated = mask_miner._accept(
        ranked, 0, [], [[(0, bytes.fromhex('AA BB CC DD'))]])
    assert accepted == [ranked[1]]
    assert not truncated


def test_screening_can_imply_wildcard_subpattern(monkeypatch):
    ranked = [
        {
            'file_offset': 0,
            'length': 4,
            '_pattern': Pattern.from_hex('AA BB CC DD')
        },
        {
            'file_offset': 1,
            'length': 2,
            '_pattern': Pattern.from_hex('BB ??')
        },
    ]
    scanned = []
    search = Pattern.search

    def spy(self, regions, first_only=False):
        scanned.append(len(self.data))
        return search(self, regions, first_only)

    monkeypatch.setattr(Pattern, 'search', spy)
    accepted, truncated = mask_miner._accept(ranked, 0, [], [[(0, b'xxxx')]])
    assert accepted == ranked
    assert not truncated
    assert scanned == [2]
