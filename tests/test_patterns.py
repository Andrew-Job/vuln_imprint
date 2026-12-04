"""Pattern parsing, cached properties and the reference matcher."""
from factory.patterns import Pattern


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
